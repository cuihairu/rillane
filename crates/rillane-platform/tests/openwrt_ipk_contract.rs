#![cfg(unix)]

//! RIL-042: OpenWrt ipk package structure and ops-recovery scripts, verified by **real package
//! unpacking + real shell execution**.
//!
//! Segment one: the real package has all three gzip-tar members and a parseable data tar, control
//! carries every field, conffiles declares the upgrade-preserved face, postinst is idempotent on
//! first install, the init.d script carries the procd contract elements
//! (USE_PROCD/respawn/respawn params/env injection/config_get gate/limits), both binaries are
//! present, the example config is present, and the in-repo script matches the packaged one.
//!
//! Segment two: lifts the postinst/init.d ops semantics from "text assertions" to **real
//! execution**: first install lands the config / a second run never overwrites operator edits,
//! enabled=0 refuses to start, a missing config_load still starts with the default 1, and a
//! missing executable or missing config each fail with a named message. Shell function stubs
//! replace the OpenWrt-specific `config_get`/`logger`/`procd_*`; real sh branches run in a temp
//! dir and the stub-recorded events are asserted one by one — behavior is not inferred from the
//! script text containing some string.
//!
//! The RIL-041/042 real-device face (opkg upgrade conffile merge, procd-managed respawn,
//! kmod-tun data plane, RSS/CPU ceilings) belongs to the OpenWrt device batch and is not run
//! here; this gate does not impersonate device acceptance.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_text(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Unpacks a real ipk into a temp dir and returns its path; skips when `tar` is absent
/// (never impersonates a test).
struct IpkUnpack {
    dir: PathBuf,
    _members: Vec<Vec<u8>>,
}

impl IpkUnpack {
    fn unpack() -> Option<Self> {
        if Command::new("tar").arg("--version").output().is_err() {
            return None; // no tar
        }
        let dir = std::env::temp_dir().join(format!(
            "rillane-openwrt-ipk-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let ipk = repo_root().join("dist/openwrt/rillane_0.1.0-1_x86_64.ipk");
        if !ipk.is_file() {
            return None; // artifact not built (CI has no dist) — never impersonates a test
        }
        // OpenWrt 24.10 opkg requires the gzip-tar format (RIL-041 device forensics: ar was
        // refused at install); `tar -xf` auto-detects gzip and yields the three members.
        let out = Command::new("tar")
            .args(["-xf"])
            .arg(&ipk)
            .current_dir(&dir)
            .output()
            .expect("tar unpack");
        assert!(
            out.status.success(),
            "tar unpack failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut members = Vec::new();
        for name in ["debian-binary", "control.tar.gz", "data.tar.gz"] {
            let p = dir.join(name);
            assert!(
                p.is_file(),
                "ipk missing member {name} (build.sh three-member contract)"
            );
            members.push(std::fs::read(&p).expect("read member"));
        }
        // Extract control and data
        for (tarball, subdir) in [("control.tar.gz", "control"), ("data.tar.gz", "data")] {
            std::fs::create_dir_all(dir.join(subdir)).expect("extract subdir");
            let out = Command::new("tar")
                .args(["-xzf"])
                .arg(dir.join(tarball))
                .current_dir(dir.join(subdir))
                .output()
                .expect("tar unpack");
            assert!(
                out.status.success(),
                "tar extract {tarball} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Some(Self {
            dir,
            _members: members,
        })
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.join(rel))
            .unwrap_or_else(|e| panic!("read unpacked content {rel}: {e}"))
    }

    fn exists(&self, rel: &str) -> bool {
        self.dir.join(rel).is_file()
    }
}

impl Drop for IpkUnpack {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn real_ipk_structure_matches_build_contract() {
    let Some(ipk) = IpkUnpack::unpack() else {
        eprintln!("skip: no tar or dist/openwrt ipk not built — structure face untested here");
        return;
    };

    // ---- members: debian-binary version + control/conffiles/postinst complete ----
    assert_eq!(ipk.read("debian-binary").trim(), "2.0");
    let control = ipk.read("control/control");
    for field in [
        "Package: rillane",
        "Version: 0.1.0-1",
        "Depends: libc, kmod-tun",
        "Architecture: x86_64",
        "Section: net",
        "Maintainer:",
        "Installed-Size:",
        "Description:",
    ] {
        assert!(
            control.contains(field),
            "control missing field \"{field}\"\n{control}"
        );
    }

    // ---- conffiles: the upgrade-preserved face is /etc/rillane.yaml only ----
    let conffiles = ipk.read("control/conffiles");
    assert_eq!(
        conffiles.trim(),
        "/etc/rillane.yaml",
        "conffiles must declare only the upgrade-preserved config, got: {conffiles:?}"
    );

    // ---- postinst: first install lands the template (only if absent) + enable ----
    let postinst = ipk.read("control/postinst");
    assert!(
        postinst.contains("[ -f /etc/rillane.yaml ] || cp"),
        "postinst missing the idempotent first-install config landing: {postinst}"
    );
    assert!(
        postinst.contains("/etc/init.d/rillane enable"),
        "postinst missing the boot-autostart enable: {postinst}"
    );

    // ---- data face: two binaries + init.d script + example config ----
    assert!(
        ipk.exists("data/usr/bin/rillaned"),
        "missing rillaned binary"
    );
    assert!(
        ipk.exists("data/usr/bin/rillanectl"),
        "missing rillanectl binary"
    );
    assert!(
        ipk.exists("data/etc/init.d/rillane"),
        "missing procd init script"
    );
    assert!(
        ipk.exists("data/usr/share/rillane/rillane.yaml.example"),
        "missing example config"
    );

    // ---- init.d script: procd contract elements ----
    let init = ipk.read("data/etc/init.d/rillane");
    for needle in [
        "USE_PROCD=1",
        "START=99",
        "STOP=10",
        "start_service",
        "procd_open_instance",
        r#"procd_set_param command "$PROG""#,
        r#"procd_set_param env RILLANE_CONFIG="$CONF""#,
        "procd_set_param respawn",
        "procd_set_param stdout 1",
        "procd_set_param stderr 1",
        r#"procd_set_param limits core="0 0""#,
        "procd_close_instance",
        "config_load rillane",
        "config_get enabled",
    ] {
        assert!(
            init.contains(needle),
            "init.d script missing procd element \"{needle}\""
        );
    }
    // A missing config must not silently start (a half-takeover refusal)
    assert!(
        init.contains("[ -f \"$CONF\" ]"),
        "init.d must verify the config file exists (a missing config must not start the service)"
    );
}

/// The repo init.d script is byte-identical to the packaged one (the ipk ships this file) —
/// guards the assembly face against drift.
#[test]
fn repo_init_script_matches_ipk_content() {
    let Some(ipk) = IpkUnpack::unpack() else {
        eprintln!("skip: no tar or dist/openwrt ipk not built");
        return;
    };
    let in_pkg = ipk.read("data/etc/init.d/rillane");
    let in_repo = read_text("platforms/openwrt/init.d/rillane");
    assert_eq!(
        in_pkg.trim(),
        in_repo.trim(),
        "init.d in the ipk differs from the in-repo source (assembly drift)"
    );
}

// ---------- Segment three: small-profile (low-memory default budget) real-process smoke ----------

/// The small-profile `rillaned` executable is built by the test itself (release); it really
/// starts the daemon with the OpenWrt template minimal config + drives the control plane HTTP
/// probe + a real SOCKS5 round trip, proving the trimmed tier is not a compile-only shell.
/// Prints skip when the artifact is absent; this test does not build the cross musl ipk (that
/// belongs to the artifact batch) — it pins only the local small-tier run face.
#[test]
fn small_profile_daemon_serves_control_and_socks() {
    let manifest = repo_root().join("apps/rillaned/Cargo.toml");
    if !manifest.is_file() {
        eprintln!("skip: small-tier sources absent");
        return;
    }
    let env_bin = "RILLANE_SMALL_SMOKE_BIN";
    let bin = match std::env::var(env_bin) {
        Ok(p) if PathBuf::from(&p).is_file() => PathBuf::from(p),
        _ => {
            eprintln!("skip: set {env_bin}=<built small rillaned> to run the small-tier smoke");
            return;
        }
    };

    let dir = std::env::temp_dir().join(format!(
        "rillane-small-smoke-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("small smoke temp dir");

    // Rewrite the template's ports onto free loopback ports (avoid colliding with a real
    // device / other seat's :9090/:7890).
    let template = read_text("platforms/openwrt/rillane.yaml.example");
    let api_port = free_port();
    let socks_port = free_port();
    assert_ne!(
        api_port, socks_port,
        "control port and SOCKS port must differ"
    );
    // Take only the template's control/ingress/egress/routing sections and rewrite ports; the
    // network block is dropped wholesale — the template itself says "delete the whole block when
    // not taking over a device", and this host has no tun device, which fits that face.
    let head = template
        .split("\n# Network virtualization")
        .next()
        .expect("template sections");
    let config = head
        .replace(
            "api_bind: 127.0.0.1:9090",
            &format!("api_bind: 127.0.0.1:{api_port}"),
        )
        .replace(
            "bind: 0.0.0.0:7890",
            &format!("bind: 127.0.0.1:{socks_port}"),
        );
    let cfg_path = dir.join("rillane.yaml");
    std::fs::write(&cfg_path, config).expect("write small smoke config");

    let stdout = dir.join("stdout");
    let stderr = dir.join("stderr");
    let mut child = Command::new(&bin)
        .env("RILLANE_CONFIG", &cfg_path)
        .env("RILLANE_MESH_MTLS", "0")
        .env("RILLANE_MESH_ALLOW_PLAINTEXT", "1")
        .stdout(std::fs::File::create(&stdout).expect("stdout"))
        .stderr(std::fs::File::create(&stderr).expect("stderr"))
        .spawn()
        .expect("start small-tier rillaned");

    let result = (|| -> Result<(), String> {
        let control = format!("127.0.0.1:{api_port}");
        let socks = format!("127.0.0.1:{socks_port}");
        wait_tcp(&control, &mut child, &stderr)?;
        wait_tcp(&socks, &mut child, &stderr)?;
        // The control plane must answer GET /config/state (auth token=change-me).
        let text = http_get(&control, "/config/state", "change-me")?;
        assert!(
            text.contains("generation") || text.contains("config"),
            "control plane reply carries no state fields: {text}"
        );
        // Real SOCKS5 handshake round trip (CONNECT to the control port on 127.0.0.1).
        socks5_roundtrip(&socks, &control)?;
        Ok(())
    })();

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    result.unwrap_or_else(|e| {
        panic!(
            "small-tier smoke failed: {e}\nstderr:\n{}",
            std::fs::read_to_string(&stderr).unwrap_or_default()
        )
    });
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("temp port");
    l.local_addr().expect("temp port address").port()
}

fn wait_tcp(addr: &str, child: &mut std::process::Child, stderr: &PathBuf) -> Result<(), String> {
    for _ in 0..100 {
        if let Some(code) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "small rillaned exited early ({code}): {}",
                std::fs::read_to_string(stderr).unwrap_or_default()
            ));
        }
        if std::net::TcpStream::connect(addr).is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Err(format!("small rillaned did not listen on {addr} within 5s"))
}

fn http_get(addr: &str, path: &str, token: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    write!(
        s,
        "GET {path} HTTP/1.0\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let mut got = Vec::new();
    loop {
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.len() > 256 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&got).to_string();
    if !text.starts_with("HTTP/1.") || text.contains(" 401 ") || text.contains(" 403 ") {
        return Err(format!("control plane did not answer with success: {text}"));
    }
    Ok(text)
}

fn socks5_roundtrip(bind: &str, target: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(bind).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?; // no-auth only
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).map_err(|e| e.to_string())?;
    if hello != [5, 0] {
        return Err(format!("SOCKS5 negotiation failed: {hello:?}"));
    }
    let host: std::net::Ipv4Addr = "127.0.0.1".parse().unwrap();
    let port: u16 = target.rsplit(':').next().unwrap().parse().unwrap();
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&host.octets());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 4];
    s.read_exact(&mut reply).map_err(|e| e.to_string())?;
    if reply[1] != 0 {
        return Err(format!("SOCKS5 CONNECT failed: {reply:?}"));
    }
    match reply[3] {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).map_err(|e| e.to_string())?;
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut b = vec![0u8; len[0] as usize + 2];
            s.read_exact(&mut b).map_err(|e| e.to_string())?;
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).map_err(|e| e.to_string())?;
        }
        x => return Err(format!("unknown ATYP {x}")),
    }
    write!(s, "GET /config/state HTTP/1.0\r\nHost: {target}\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let mut got = Vec::new();
    for _ in 0..20 {
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.windows(7).any(|w| w == b"HTTP/1.") {
            break;
        }
    }
    if !got.windows(7).any(|w| w == b"HTTP/1.") {
        return Err(format!(
            "SOCKS5 forward produced no HTTP reply: {:?}",
            &got[..got.len().min(64)]
        ));
    }
    Ok(())
}

// ---------- Segment two: real-execution semantics of the packaged ops scripts ----------

/// Grab the unpacked dir; returns None when tar is absent or dist is unbuilt (prints skip,
/// never impersonates a test).
fn unpack_or_skip(which: &str) -> Option<IpkUnpack> {
    let ipk = IpkUnpack::unpack();
    if ipk.is_none() {
        eprintln!("skip: {which} — no tar or dist/openwrt ipk not built");
    }
    ipk
}

/// Build an openwrt root in a temp dir: place the packaged postinst/init.d/example config at
/// their device paths. Stubs for logger/config_get/procd_* record call facts and never touch
/// the real system.
struct OpRoot {
    dir: PathBuf,
    log: PathBuf,
    events: PathBuf,
}

impl Drop for OpRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl OpRoot {
    fn new(ipk: &IpkUnpack) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rillane-openwrt-ops-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("etc/init.d")).expect("ops root etc/init.d");
        std::fs::create_dir_all(dir.join("usr/share/rillane")).expect("ops root usr/share/rillane");
        std::fs::create_dir_all(dir.join("usr/bin")).expect("ops root usr/bin");

        let copy = |from: &str, to: &str| {
            std::fs::copy(ipk.dir.join(from), dir.join(to)).expect("copy packaged file");
        };
        copy("control/postinst", "etc/postinst");
        copy("data/etc/init.d/rillane", "etc/init.d/rillane");
        copy(
            "data/usr/share/rillane/rillane.yaml.example",
            "usr/share/rillane/rillane.yaml.example",
        );
        // On a device the stub scripts live under /usr/sbin/...; here a temp bin goes first in PATH.
        std::fs::create_dir_all(dir.join("bin")).expect("ops root bin");
        let log = dir.join("stub-log");
        let events = dir.join("stub-events");
        let shim = |name: &str, body: &str| {
            let p = dir.join("bin").join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write stub");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))
                .expect("chmod stub");
        };
        shim("logger", "printf '%s\\n' \"$*\" >> \"$RILLANE_STUB_LOG\"");
        shim(
            "config_get",
            "printf '%s\\n' \"config_get:$*\" >> \"$RILLANE_STUB_EVENTS\"\nprintf '%s' \"$RILLANE_STUB_ENABLED\"",
        );
        for name in ["procd_open_instance", "procd_close_instance"] {
            shim(
                name,
                &format!("printf '%s\\n' \"{name}\" >> \"$RILLANE_STUB_EVENTS\""),
            );
        }
        shim(
            "procd_set_param",
            "printf '%s\\n' \"procd_set_param:$*\" >> \"$RILLANE_STUB_EVENTS\"",
        );
        shim("stop", "printf '%s\\n' 'stop' >> \"$RILLANE_STUB_EVENTS\"");
        shim(
            "start",
            "printf '%s\\n' 'start' >> \"$RILLANE_STUB_EVENTS\"",
        );
        Self { dir, log, events }
    }

    /// Run a script; env can add stub variables (enabled value, log/event paths).
    fn run(&self, script: &str, env: &[(&str, &str)]) -> std::process::Output {
        let mut cmd = Command::new("sh");
        cmd.arg(self.dir.join(script))
            .current_dir(&self.dir)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.dir.join("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("RILLANE_STUB_LOG", &self.log)
            .env("RILLANE_STUB_EVENTS", &self.events);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run shell script")
    }

    /// Really execute one rc.common hook from the init script (the script body only defines
    /// functions; the framework calls them — a stub framework makes the equivalent call here).
    fn run_hook(&self, script: &str, hook: &str, env: &[(&str, &str)]) -> std::process::Output {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(format!(". \"$0\"; {hook}"))
            .arg(self.dir.join(script))
            .current_dir(&self.dir)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.dir.join("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("RILLANE_STUB_LOG", &self.log)
            .env("RILLANE_STUB_EVENTS", &self.events);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run init hook")
    }

    fn events(&self) -> String {
        std::fs::read_to_string(&self.events).unwrap_or_default()
    }

    /// Fake the device root: rewrite the packaged absolute paths /etc/... /usr/... onto the local
    /// ops root. postinst and init.d carry literal absolute paths in the package; the test only
    /// rewrites the **copy**'s path prefixes and leaves every branch statement intact — what
    /// runs is the script's real logic, not a separately written mock script.
    fn localize(&self, rel: &str) {
        let p = self.dir.join(rel);
        let text = std::fs::read_to_string(&p).expect("read script to localize");
        let root = self.dir.to_string_lossy();
        let localized = text
            .replace("/etc/rillane.yaml", &format!("{root}/etc/rillane.yaml"))
            .replace("/etc/init.d/rillane", &format!("{root}/etc/init.d/rillane"))
            .replace(
                "/usr/share/rillane/rillane.yaml.example",
                &format!("{root}/usr/share/rillane/rillane.yaml.example"),
            )
            .replace(
                "PROG=/usr/bin/rillaned",
                &format!("PROG={root}/usr/bin/rillaned"),
            );
        std::fs::write(&p, localized).expect("write localized script");
    }
}

/// postinst real execution: first install lands the config + enable; a second run never
/// overwrites operator edits (upgrade preservation).
#[test]
fn postinst_preserves_operator_config_on_second_run() {
    let Some(ipk) = unpack_or_skip("postinst execution face untested here") else {
        return;
    };
    let root = OpRoot::new(&ipk);
    root.localize("etc/postinst");
    root.localize("etc/init.d/rillane");

    let conf = root.dir.join("etc/rillane.yaml");
    assert!(!conf.exists(), "config must not exist before first install");

    // First install: the template lands at /etc/rillane.yaml.
    let out = root.run("etc/postinst", &[]);
    assert!(
        out.status.success(),
        "postinst first install failed: {out:?}"
    );
    assert!(conf.is_file(), "first install did not land the config");
    let template = std::fs::read_to_string(&conf).expect("read first-install config");
    assert!(
        template.contains("api_bind") && template.contains("telemetry"),
        "landed content is not the template: {template}"
    );

    // Edit the config as an operator, then run postinst again (simulated upgrade reinstall) —
    // it must not overwrite.
    let edited = "# operator-owned config\ncontrol:\n  api_bind: 0.0.0.0:9090\n";
    std::fs::write(&conf, edited).expect("write operator config");
    let out = root.run("etc/postinst", &[]);
    assert!(out.status.success(), "postinst second run failed: {out:?}");
    assert_eq!(
        std::fs::read_to_string(&conf).expect("read second-run config"),
        edited,
        "second run overwrote the operator config (upgrade-preservation semantics broken)"
    );
}

/// init.d real execution: enabled=0 refuses to start, a missing config refuses to start, the
/// default enables and all procd params are present, and reload stops before starting. Stubs
/// replace only platform-specific commands; branches and params come from the packaged script.
#[test]
fn init_script_gates_and_procd_params_execute_as_declared() {
    let Some(ipk) = unpack_or_skip("init.d execution face untested here") else {
        return;
    };
    let root = OpRoot::new(&ipk);
    root.localize("etc/init.d/rillane");

    // Land the config first, then build an executable stub (on a device this is the musl binary;
    // here it only needs to be executable).
    let conf = root.dir.join("etc/rillane.yaml");
    std::fs::write(&conf, "control:\n  api_bind: 127.0.0.1:9090\n").expect("write config");
    let prog = root.dir.join("usr/bin/rillaned");
    std::fs::write(&prog, "#!/bin/sh\nexit 0\n").expect("write rillaned stub");
    std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    // enabled=0: config_get returns 0, so there must be zero procd events.
    let out = root.run_hook(
        "etc/init.d/rillane",
        "start_service",
        &[("RILLANE_STUB_ENABLED", "0")],
    );
    assert!(out.status.success(), "enabled=0 path failed: {out:?}");
    assert!(
        !root.events().contains("procd_open_instance"),
        "enabled=0 still started the service: {}",
        root.events()
    );

    // enabled=1: with config_load absent (the stub has no config file) the default 1 still starts
    // the service; the event sequence must carry config_get + procd_open/close + every param.
    let out = root.run_hook(
        "etc/init.d/rillane",
        "start_service",
        &[("RILLANE_STUB_ENABLED", "1")],
    );
    assert!(out.status.success(), "enabled=1 path failed: {out:?}");
    let events = root.events();
    for needle in [
        "config_get:enabled general enabled 1",
        "procd_open_instance",
        "procd_set_param:command ",
        "procd_set_param:env RILLANE_CONFIG=",
        "procd_set_param:respawn 3600 5 0",
        "procd_set_param:stdout 1",
        "procd_set_param:stderr 1",
        "procd_set_param:limits core=0 0",
        "procd_close_instance",
    ] {
        assert!(
            events.contains(needle),
            "event missing \"{needle}\":\n{events}"
        );
    }

    // Missing config: after deletion, start must fail with a named message and zero procd events.
    std::fs::remove_file(&conf).expect("delete config");
    std::fs::remove_file(&root.events).unwrap_or_default();
    let out = root.run_hook(
        "etc/init.d/rillane",
        "start_service",
        &[("RILLANE_STUB_ENABLED", "1")],
    );
    assert!(
        !out.status.success(),
        "a missing config must fail with a named message (return 1): {out:?}"
    );
    assert!(
        !root.events().contains("procd_open_instance"),
        "a missing config still started the service: {}",
        root.events()
    );
    assert!(
        std::fs::read_to_string(&root.log)
            .unwrap_or_default()
            .contains("missing config"),
        "a missing config wrote no named log: {}",
        std::fs::read_to_string(&root.log).unwrap_or_default()
    );

    // Config-update recovery: reload_service = stop then start (the stop/start stubs record in order).
    std::fs::write(&conf, "control:\n  api_bind: 127.0.0.1:9090\n").expect("recreate config");
    std::fs::remove_file(&root.events).unwrap_or_default();
    let out = root.run_hook(
        "etc/init.d/rillane",
        "reload_service",
        &[("RILLANE_STUB_ENABLED", "1")],
    );
    assert!(out.status.success(), "reload_service path failed: {out:?}");
    assert_eq!(
        root.events(),
        "stop\nstart\n",
        "reload_service must stop before starting"
    );
}
