// RIL-158 netns contract: the gateway switch tool driven against a real
// kernel inside an isolated network namespace (`sudo unshare -n`).
//
// The seat has passwordless sudo and user namespaces are disabled, so the
// harness re-executes this test binary as root inside `unshare -n` (the
// established seat pattern; `unshare -Urn` does not work here). When sudo or
// namespace creation is unavailable (restricted CI), the test skips itself
// rather than faking a pass — the acceptance evidence quotes a real run.
//
// Scenarios, all through the real CLI binary except the simulated crash
// windows, which by definition cannot come from the switch's own process:
//   A  same-interface switch (two gateways on one interface)
//   B  DHCP/VPN conflict (two interfaces, each with a default; interface
//      derivation exercised by omitting --interface)
//   C  crash windows (receipt written / row added / dels done) converging
//      through restore, including the canonical-row fallback branch
//   D  IPv6 same-interface switch (canonical row pins the kernel's metric form)

// The whole gate drives Linux kernel network namespaces through
// `sudo unshare -n`; on non-Linux hosts there is no `unshare`, `ip` or
// passwordless sudo to drive, so the gate is Linux-only.
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::{Command, Output};

const CHILD_ENV: &str = "GATEWAY_SWITCHER_NETNS_CHILD";

#[test]
fn netns_switch_contract() {
    if std::env::var(CHILD_ENV).is_ok() {
        run_scenarios();
        return;
    }
    let sudo_ok = Command::new("sudo").arg("-n").arg("true").status();
    match sudo_ok {
        Ok(status) if status.success() => {}
        Ok(_) => {
            println!("skip: passwordless sudo unavailable; netns contract not executed");
            return;
        }
        Err(error) => {
            println!("skip: cannot run sudo ({error}); netns contract not executed");
            return;
        }
    }
    let exe = std::env::current_exe().expect("test binary path");
    // The child marker must ride INSIDE the sudo chain (`unshare -n env
    // VAR=1 ...`): sudo's env_reset strips the caller's environment, and a
    // stripped marker makes the child re-spawn itself — an unbounded fork
    // bomb (observed live: ~14k sudo processes before the kill).
    let marker = format!("{CHILD_ENV}=1");
    let output = Command::new("sudo")
        .args(["-n", "unshare", "-n", "env", &marker])
        .arg(&exe)
        .arg("netns_switch_contract")
        .arg("--exact")
        .arg("--nocapture")
        .output()
        .expect("spawn unshare");
    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("Operation not permitted") || stderr.contains("Operation not allowed") {
            println!("skip: namespace creation refused here; netns contract not executed");
            return;
        }
        panic!(
            "netns contract child failed ({}); output above",
            output.status
        );
    }
}

fn ip(args: &[&str]) -> Output {
    Command::new("ip")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .expect("spawn ip")
}

fn ip_ok(args: &[&str]) {
    let out = ip(args);
    assert!(
        out.status.success(),
        "ip {:?} failed ({}): {}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
}

/// Verbatim default rows for one family — the same face the receipt stores.
fn snapshot(flag: &str) -> Vec<String> {
    let out = ip(&[flag, "route", "show", "table", "all", "exact", "default"]);
    assert!(
        out.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect()
}

fn flush_defaults(flag: &str) {
    for _ in 0..32 {
        let rows = snapshot(flag);
        if rows.is_empty() {
            return;
        }
        for row in rows {
            let mut args: Vec<&str> = vec![flag, "route", "del"];
            args.extend(row.split_whitespace());
            ip_ok(&args);
        }
    }
    panic!("could not flush {flag} defaults after 32 rounds");
}

fn assert_set(actual: &[String], expected: &[&str], label: &str) {
    let mut left: Vec<String> = actual.to_vec();
    left.sort();
    let mut right: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
    right.sort();
    assert_eq!(
        left, right,
        "{label}: default rows diverged\nsnapshot: {actual:?}"
    );
}

fn run_bin(bin: &PathBuf, args: &[&str]) -> (bool, String) {
    let out = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .expect("spawn gateway-switcher");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn run_bin_ok(bin: &PathBuf, args: &[&str], label: &str) -> String {
    let (ok, text) = run_bin(bin, args);
    assert!(ok, "{label}: gateway-switcher {:?} failed:\n{text}", args);
    text
}

fn run_bin_fails(bin: &PathBuf, args: &[&str], label: &str) -> String {
    let (ok, text) = run_bin(bin, args);
    assert!(
        !ok,
        "{label}: gateway-switcher {:?} should have refused:\n{text}",
        args
    );
    text
}

fn receipt_path(name: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/gsw-netns-{name}.json"))
}

fn write_receipt(path: &PathBuf, json: serde_json::Value) {
    std::fs::write(path, serde_json::to_string_pretty(&json).unwrap()).expect("write receipt");
}

fn cleanup(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

fn receipt_json(
    gateway: &str,
    interface: &str,
    preexisting: bool,
    removed: &[&str],
    applied: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "created_utc": "2026-12-06T00:00:00Z",
        "family": "ipv4",
        "target": { "gateway": gateway, "interface": interface },
        "target_preexisting": preexisting,
        "removed": removed,
        "applied": applied,
        "host": "netns-contract"
    })
}

fn run_scenarios() {
    let bin = switcher_bin();
    assert!(
        bin.is_file(),
        "gateway-switcher binary not found at {}",
        bin.display()
    );
    println!("using binary: {}", bin.display());

    // Namespace fabric: two interfaces, one per candidate gateway plane.
    ip_ok(&["link", "set", "lo", "up"]);
    ip_ok(&[
        "link", "add", "gsw0", "type", "veth", "peer", "name", "gsw0p",
    ]);
    ip_ok(&[
        "link", "add", "gsw1", "type", "veth", "peer", "name", "gsw1p",
    ]);
    for iface in ["gsw0", "gsw0p", "gsw1", "gsw1p"] {
        ip_ok(&["link", "set", iface, "up"]);
    }
    ip_ok(&["addr", "add", "10.77.0.2/24", "dev", "gsw0"]);
    ip_ok(&["addr", "add", "10.78.0.2/24", "dev", "gsw1"]);
    ip_ok(&["-6", "addr", "add", "fd00:7700::2/64", "dev", "gsw0"]);

    scenario_a_same_interface(&bin);
    scenario_b_dhcp_vpn_conflict(&bin);
    scenario_c_crash_windows(&bin);
    scenario_d_ipv6(&bin);
}

const CANONICAL_A: &str = "default via 10.77.0.254 dev gsw0";
const ROW_METRIC_100: &str = "default via 10.77.0.1 dev gsw0 metric 100";
const ROW_METRIC_200: &str = "default via 10.77.0.254 dev gsw0 metric 200";
const ROW_GSW1_METRIC_50: &str = "default via 10.78.0.1 dev gsw1 metric 50";

fn scenario_a_same_interface(bin: &PathBuf) {
    println!("--- scenario A: same-interface switch");
    flush_defaults("-4");
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.254",
        "dev",
        "gsw0",
        "metric",
        "200",
    ]);
    let before = snapshot("-4");
    assert_set(&before, &[ROW_METRIC_100, ROW_METRIC_200], "A setup");

    let receipt = receipt_path("a");
    cleanup(std::slice::from_ref(&receipt));

    let preview = run_bin_ok(
        bin,
        &["preview", "--to", "10.77.0.254", "--interface", "gsw0"],
        "A preview",
    );
    assert!(
        preview.contains("\"target_preexisting\": true"),
        "A preview JSON: {preview}"
    );
    // The conflicting row surfaces twice: once in the `ip route del` hint
    // line, once in the receipt JSON's removed array.
    assert!(
        preview.contains("default via 10.77.0.1 dev gsw0 metric 100"),
        "A preview lists the conflicting row: {preview}"
    );

    run_bin_fails(
        bin,
        &[
            "apply",
            "--to",
            "10.77.0.254",
            "--interface",
            "gsw0",
            "--receipt",
            receipt.to_str().unwrap(),
        ],
        "A apply without --yes must refuse",
    );
    assert_eq!(snapshot("-4").len(), 2, "A refusal must not touch routes");
    assert!(!receipt.exists(), "A refusal must not write a receipt");

    run_bin_ok(bin, &["candidates"], "A candidates");
    run_bin_ok(
        bin,
        &[
            "apply",
            "--to",
            "10.77.0.254",
            "--interface",
            "gsw0",
            "--receipt",
            receipt.to_str().unwrap(),
            "--yes",
        ],
        "A apply",
    );

    let after = snapshot("-4");
    assert!(
        after.iter().any(|row| row == CANONICAL_A),
        "A: canonical row present: {after:?}"
    );
    assert!(
        after.iter().any(|row| row == ROW_METRIC_200),
        "A: pre-existing target row kept: {after:?}"
    );
    assert!(
        after.iter().all(|row| !row.contains("via 10.77.0.1")),
        "A: conflicting row removed: {after:?}"
    );
    assert!(
        receipt.exists(),
        "A: receipt survives until restore consumes it"
    );

    let verify = run_bin_ok(
        bin,
        &["verify", "--to", "10.77.0.254", "--interface", "gsw0"],
        "A verify",
    );
    assert!(verify.contains("PASS"), "A verify output: {verify}");

    run_bin_ok(
        bin,
        &["restore", "--receipt", receipt.to_str().unwrap()],
        "A restore",
    );
    assert_set(
        &snapshot("-4"),
        &[ROW_METRIC_100, ROW_METRIC_200],
        "A restored",
    );
    assert!(!receipt.exists(), "A: receipt consumed by restore");
    cleanup(std::slice::from_ref(&receipt));
}

fn scenario_b_dhcp_vpn_conflict(bin: &PathBuf) {
    println!("--- scenario B: DHCP/VPN conflict, interface derived");
    flush_defaults("-4");
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.78.0.1",
        "dev",
        "gsw1",
        "metric",
        "50",
    ]);
    let before = snapshot("-4");
    assert_set(&before, &[ROW_METRIC_100, ROW_GSW1_METRIC_50], "B setup");

    let receipt = receipt_path("b");
    cleanup(std::slice::from_ref(&receipt));

    // B1: switch to the VPN's own gateway. Its metric-50 row IS the target
    // row, so it pre-exists: apply adds the winning metric-0 row, removes the
    // conflicting gsw0 row, and keeps the daemon-managed row untouched.
    let preview = run_bin_ok(
        bin,
        &["preview", "--to", "10.78.0.1"],
        "B1 preview without --interface",
    );
    assert!(
        preview.contains("\"interface\": \"gsw1\""),
        "B1: interface must be derived from the kernel (gsw1): {preview}"
    );
    assert!(
        preview.contains("\"target_preexisting\": true"),
        "B1 preview JSON: {preview}"
    );

    run_bin_ok(
        bin,
        &[
            "apply",
            "--to",
            "10.78.0.1",
            "--receipt",
            receipt.to_str().unwrap(),
            "--yes",
        ],
        "B1 apply",
    );
    let after = snapshot("-4");
    assert_set(
        &after,
        &["default via 10.78.0.1 dev gsw1", ROW_GSW1_METRIC_50],
        "B1: canonical winner + untouched daemon row",
    );

    let verify = run_bin_ok(
        bin,
        &["verify", "--to", "10.78.0.1"],
        "B1 verify with derivation",
    );
    assert!(verify.contains("PASS"), "B1 verify output: {verify}");

    run_bin_ok(
        bin,
        &["restore", "--receipt", receipt.to_str().unwrap()],
        "B1 restore",
    );
    assert_set(
        &snapshot("-4"),
        &[ROW_METRIC_100, ROW_GSW1_METRIC_50],
        "B1 restored verbatim",
    );

    // B2: switch to a gateway with no pre-existing row — every default must
    // go, the canonical row is the only one left, and restore brings both
    // planes back.
    let preview = run_bin_ok(
        bin,
        &["preview", "--to", "10.78.0.254"],
        "B2 preview fresh gateway",
    );
    assert!(
        preview.contains("\"target_preexisting\": false"),
        "B2 preview JSON: {preview}"
    );
    run_bin_ok(
        bin,
        &[
            "apply",
            "--to",
            "10.78.0.254",
            "--receipt",
            receipt.to_str().unwrap(),
            "--yes",
        ],
        "B2 apply",
    );
    assert_set(
        &snapshot("-4"),
        &["default via 10.78.0.254 dev gsw1"],
        "B2: single fresh winner",
    );
    let verify = run_bin_ok(bin, &["verify", "--to", "10.78.0.254"], "B2 verify");
    assert!(verify.contains("PASS"), "B2 verify output: {verify}");
    run_bin_ok(
        bin,
        &["restore", "--receipt", receipt.to_str().unwrap()],
        "B2 restore",
    );
    assert_set(
        &snapshot("-4"),
        &[ROW_METRIC_100, ROW_GSW1_METRIC_50],
        "B2 restored verbatim",
    );
    cleanup(std::slice::from_ref(&receipt));
}

fn scenario_c_crash_windows(bin: &PathBuf) {
    println!("--- scenario C: crash windows converge through restore");

    // C1: receipt written, nothing mutated — restore is a no-op that still
    // consumes the receipt.
    flush_defaults("-4");
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    let c1 = receipt_path("c1");
    write_receipt(
        &c1,
        receipt_json("10.77.0.254", "gsw0", false, &[ROW_METRIC_100], None),
    );
    run_bin_ok(
        bin,
        &["restore", "--receipt", c1.to_str().unwrap()],
        "C1 restore",
    );
    assert_set(&snapshot("-4"), &[ROW_METRIC_100], "C1 unchanged");
    assert!(!c1.exists(), "C1: receipt consumed");

    // C2: crashed after adding the row, before removing conflicts and before
    // the receipt rewrite (applied stays null, no pre-existing target row) —
    // the sweep branch removes the addition and re-asserts nothing extra.
    flush_defaults("-4");
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.254",
        "dev",
        "gsw0",
    ]);
    let c2 = receipt_path("c2");
    write_receipt(
        &c2,
        receipt_json("10.77.0.254", "gsw0", false, &[ROW_METRIC_100], None),
    );
    run_bin_ok(
        bin,
        &["restore", "--receipt", c2.to_str().unwrap()],
        "C2 restore",
    );
    assert_set(&snapshot("-4"), &[ROW_METRIC_100], "C2 converged");

    // C3: same window but a target row pre-existed (same-interface case) —
    // without the recorded row the fallback must delete exactly the canonical
    // form and leave the pre-existing row alone.
    flush_defaults("-4");
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.254",
        "dev",
        "gsw0",
        "metric",
        "200",
    ]);
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.254",
        "dev",
        "gsw0",
    ]);
    let c3 = receipt_path("c3");
    write_receipt(
        &c3,
        receipt_json("10.77.0.254", "gsw0", true, &[ROW_METRIC_100], None),
    );
    run_bin_ok(
        bin,
        &["restore", "--receipt", c3.to_str().unwrap()],
        "C3 restore",
    );
    assert_set(
        &snapshot("-4"),
        &[ROW_METRIC_100, ROW_METRIC_200],
        "C3 canonical-only delete",
    );

    // C4: apply got all the way through the dels, then died before the user
    // could restore — restore must still rebuild the pre-switch state.
    flush_defaults("-4");
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    let c4 = receipt_path("c4");
    write_receipt(
        &c4,
        receipt_json(
            "10.77.0.254",
            "gsw0",
            false,
            &[ROW_METRIC_100],
            Some(CANONICAL_A),
        ),
    );
    ip_ok(&[
        "-4",
        "route",
        "add",
        "default",
        "via",
        "10.77.0.254",
        "dev",
        "gsw0",
    ]);
    let _ = ip(&[
        "-4",
        "route",
        "del",
        "default",
        "via",
        "10.77.0.1",
        "dev",
        "gsw0",
        "metric",
        "100",
    ]);
    assert_set(&snapshot("-4"), &[CANONICAL_A], "C4 mid-apply state");
    run_bin_ok(
        bin,
        &["restore", "--receipt", c4.to_str().unwrap()],
        "C4 restore",
    );
    assert_set(
        &snapshot("-4"),
        &[ROW_METRIC_100],
        "C4 rebuilt pre-switch state",
    );

    cleanup(&[c1, c2, c3, c4]);
}

fn scenario_d_ipv6(bin: &PathBuf) {
    println!("--- scenario D: IPv6 same-interface switch");
    flush_defaults("-6");
    // Row forms carry the kernel's `pref medium` suffix on this iproute2, so
    // the pre-switch snapshot is captured verbatim instead of hardcoded; the
    // pinned facts (winner row prefix, metric) are asserted as prefixes.
    ip_ok(&[
        "-6",
        "route",
        "add",
        "default",
        "via",
        "fd00:7700::1",
        "dev",
        "gsw0",
        "metric",
        "1024",
    ]);
    ip_ok(&[
        "-6",
        "route",
        "add",
        "default",
        "via",
        "fd00:7700::254",
        "dev",
        "gsw0",
        "metric",
        "2048",
    ]);
    let before = snapshot("-6");
    assert_eq!(before.len(), 2, "D setup rows: {before:?}");
    assert!(
        before
            .iter()
            .any(|row| row.starts_with("default via fd00:7700::1 dev gsw0 metric 1024")),
        "D setup: {before:?}"
    );
    assert!(
        before
            .iter()
            .any(|row| row.starts_with("default via fd00:7700::254 dev gsw0 metric 2048")),
        "D setup: {before:?}"
    );

    let receipt = receipt_path("d");
    cleanup(std::slice::from_ref(&receipt));
    run_bin_ok(
        bin,
        &[
            "apply",
            "--to",
            "fd00:7700::254",
            "--interface",
            "gsw0",
            "--receipt",
            receipt.to_str().unwrap(),
            "--yes",
        ],
        "D apply",
    );
    let after = snapshot("-6");
    // Pins the no-metric IPv6 add: the kernel assigns metric 1024. The ::1
    // row may be gone by our own del OR by the kernel's same-metric replace
    // side effect — either way it must not be in the final state.
    assert!(
        after
            .iter()
            .any(|row| row.starts_with("default via fd00:7700::254 dev gsw0 metric 1024")),
        "D: canonical winner row: {after:?}"
    );
    assert!(
        after
            .iter()
            .any(|row| row.starts_with("default via fd00:7700::254 dev gsw0 metric 2048")),
        "D: pre-existing target row kept: {after:?}"
    );
    assert!(
        after
            .iter()
            .all(|row| !row.starts_with("default via fd00:7700::1")),
        "D: conflicting row gone: {after:?}"
    );

    let verify = run_bin_ok(
        bin,
        &["verify", "--to", "fd00:7700::254", "--interface", "gsw0"],
        "D verify",
    );
    assert!(verify.contains("PASS"), "D verify output: {verify}");

    run_bin_ok(
        bin,
        &["restore", "--receipt", receipt.to_str().unwrap()],
        "D restore",
    );
    assert_set(
        &snapshot("-6"),
        &before.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "D restored verbatim",
    );
    cleanup(std::slice::from_ref(&receipt));
}

/// Same contract as the usage_bridge locator: try the classic top-level bin,
/// explicit target dirs, then the cargo 1.100 build-layout out/ home.
///
/// `cargo test` does not export CARGO_TARGET_DIR to the test process, so under
/// `cargo llvm-cov` the bin lands in `target/llvm-cov-target/debug/` while that
/// var *and* the repo-root `target/debug/` are both empty on a clean runner.
/// Without the llvm-cov candidate this locator missed every case the coverage
/// job actually produces and panicked with exit 101. The untouched
/// `contract-bins` dir is probed too, matching the pre-build the coverage job
/// already does for `rillane-mcp`.
fn switcher_bin() -> PathBuf {
    if let Ok(path) = std::env::var("RIL_GATEWAY_SWITCHER_BIN") {
        return PathBuf::from(path);
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest.join("../..");
    let base = match std::env::var("CARGO_TARGET_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => repo_root.join("target"),
    };
    let debug_dirs = [
        base.join("debug"),
        repo_root.join("target/llvm-cov-target/debug"),
        repo_root.join("target/contract-bins/debug"),
        repo_root.join("target/debug"),
    ];
    for dir in debug_dirs {
        let top = dir.join("gateway-switcher");
        if top.is_file() {
            return top;
        }
        // cargo 1.100 relocates per-package outputs to
        // `debug/build/<pkg>/<hash>/out/` with no top-level bin link.
        if let Ok(entries) = std::fs::read_dir(dir.join("build/gateway-switcher")) {
            for entry in entries.flatten() {
                for name in ["gateway-switcher", "gateway_switcher"] {
                    let cand = entry.path().join("out").join(name);
                    if cand.is_file() {
                        return cand;
                    }
                }
            }
        }
    }
    base.join("debug").join("gateway-switcher")
}
