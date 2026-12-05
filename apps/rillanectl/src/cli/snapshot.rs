use std::fs;

use reqwest::blocking::Client;

pub(crate) fn fetch_json_snapshot(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
) {
    fetch_json_snapshot_with(client, token, url, out_path, log, &|_v| {});
}

/// Snapshot fetch with JSON egress transform (RIL-058: runtime_config/subscription lists
/// are transformed to strip secrets before being written -- egress gate before write).
pub(crate) fn fetch_json_snapshot_with(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
    transform: &dyn Fn(&mut serde_json::Value),
) {
    let mut req = client.get(url);
    if let Some(t) = token {
        req = req.header("x-admin-token", t);
    }

    match req.send() {
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>() {
            Ok(mut v) => {
                transform(&mut v);
                let body = serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string());
                match fs::write(out_path, body) {
                    Ok(()) => log.push_str(&format!(
                        "{}: ok\n",
                        out_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("json")
                    )),
                    Err(e) => log.push_str(&format!(
                        "{}: write failed: {e}\n",
                        out_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("json")
                    )),
                }
            }
            Err(e) => log.push_str(&format!(
                "{}: json parse failed: {e}\n",
                out_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("json")
            )),
        },
        Ok(r) => log.push_str(&format!(
            "{}: http {} ({url})\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("json"),
            r.status().as_u16()
        )),
        Err(e) => log.push_str(&format!(
            "{}: request failed: {e}\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("json")
        )),
    }
}

pub(crate) fn fetch_text_snapshot(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
) {
    fetch_text_snapshot_with(client, token, url, out_path, log, &|text| text.to_string());
}

/// Snapshot fetch with text egress transform (RIL-058: event/log streams have secrets stripped
/// line by line + sanitized before being written).
pub(crate) fn fetch_text_snapshot_with(
    client: &Client,
    token: Option<&str>,
    url: &str,
    out_path: &std::path::Path,
    log: &mut String,
    transform: &dyn Fn(&str) -> String,
) {
    let mut req = client.get(url);
    if let Some(t) = token {
        req = req.header("x-admin-token", t);
    }

    match req.send() {
        Ok(r) if r.status().is_success() => match r.text() {
            Ok(t) => match fs::write(out_path, transform(&t)) {
                Ok(()) => log.push_str(&format!(
                    "{}: ok\n",
                    out_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("text")
                )),
                Err(e) => log.push_str(&format!(
                    "{}: write failed: {e}\n",
                    out_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("text")
                )),
            },
            Err(e) => log.push_str(&format!(
                "{}: read failed: {e}\n",
                out_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("text")
            )),
        },
        Ok(r) => log.push_str(&format!(
            "{}: http {} ({url})\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("text"),
            r.status().as_u16()
        )),
        Err(e) => log.push_str(&format!(
            "{}: request failed: {e}\n",
            out_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("text")
        )),
    }
}

pub(crate) fn collect_local_snapshots(out_dir: &std::path::Path, log: &mut String) {
    write_cmd_snapshot_candidates(
        out_dir,
        "local_system.txt",
        &[("/usr/bin/uname", &["-a"][..]), ("uname", &["-a"][..])],
        log,
    );

    write_cmd_snapshot_candidates(
        out_dir,
        "local_routes.txt",
        &[
            // macOS / BSD
            ("/usr/sbin/netstat", &["-rn"][..]),
            ("netstat", &["-rn"][..]),
            // Linux
            ("/sbin/ip", &["route"][..]),
            ("ip", &["route"][..]),
            // Windows
            ("route", &["print"][..]),
        ],
        log,
    );

    write_cmd_snapshot_candidates(
        out_dir,
        "local_dns.txt",
        &[
            // macOS
            ("/usr/sbin/scutil", &["--dns"][..]),
            ("scutil", &["--dns"][..]),
            // Linux
            ("resolvectl", &["status"][..]),
            ("/bin/cat", &["/etc/resolv.conf"][..]),
            ("cat", &["/etc/resolv.conf"][..]),
            // Windows
            ("ipconfig", &["/all"][..]),
        ],
        log,
    );

    write_cmd_snapshot_candidates(
        out_dir,
        "local_interfaces.txt",
        &[
            // macOS / BSD
            ("/sbin/ifconfig", &[][..]),
            ("ifconfig", &[][..]),
            // Linux
            ("/sbin/ip", &["addr"][..]),
            ("ip", &["addr"][..]),
            // Windows
            ("ipconfig", &[][..]),
        ],
        log,
    );
}

pub(crate) fn write_cmd_snapshot_candidates(
    out_dir: &std::path::Path,
    file_name: &str,
    candidates: &[(&str, &[&str])],
    log: &mut String,
) {
    use std::process::Command;
    let out_path = out_dir.join(file_name);

    let mut last_err: Option<String> = None;
    let mut rendered: Option<String> = None;

    for &(bin, args) in candidates {
        match Command::new(bin).args(args).output() {
            Ok(o) => {
                let mut s = String::new();
                s.push_str(&format!("cmd: {} {}\n", bin, args.join(" ")));
                s.push_str(&format!("status: {}\n\n", o.status));
                if !o.stdout.is_empty() {
                    s.push_str("stdout:\n");
                    s.push_str(&String::from_utf8_lossy(&o.stdout));
                    if !s.ends_with('\n') {
                        s.push('\n');
                    }
                    s.push('\n');
                }
                if !o.stderr.is_empty() {
                    s.push_str("stderr:\n");
                    s.push_str(&String::from_utf8_lossy(&o.stderr));
                    if !s.ends_with('\n') {
                        s.push('\n');
                    }
                }
                rendered = Some(s);
                break;
            }
            Err(e) => {
                last_err = Some(format!("cmd: {} {}\nerror: {e}\n", bin, args.join(" ")));
                continue;
            }
        }
    }

    let rendered = rendered
        .or(last_err)
        .unwrap_or_else(|| "no candidates\n".to_string());

    match fs::write(&out_path, rendered) {
        Ok(()) => log.push_str(&format!("{file_name}: ok\n")),
        Err(e) => log.push_str(&format!("{file_name}: write failed: {e}\n")),
    }
}
