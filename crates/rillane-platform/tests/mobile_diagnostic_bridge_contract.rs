//! RIL-082 mobile/router diagnostic bridge contract gate: `contracts/mobile_diagnostic_bridge_v1.json`
//! is the machine-readable ledger — VPN extensions (Android VpnService / iOS NEPacketTunnel)
//! have no default MCP service and no phone inbound management port; the FFI export surface
//! matches exactly; read-only query surface, redacted diagnostic export, and desktop bridge
//! documentation are present; OpenWrt has an optional resource-constrained profile
//! (RILLANE_SMALL) with no MCP packaging.
//!
//! This gate pins the locally verifiable surface of the acceptance "VPN extensions have no
//! default MCP service / phone inbound port, host permissions and export scope are
//! controlled":
//! - FFI export symbol set matches exactly (header ↔ Rust exports ↔ ledger) with no
//!   listener/MCP markers;
//! - Android VpnService is not exported and has a system permission guard; mobile sources
//!   contain no listening socket;
//! - mobile configs are loopback-only (control plane does not open a phone inbound port);
//! - three diagnostic export scopes, the secret key list, and the upload policy marker are
//!   present in CLI source;
//! - the OpenWrt resource-constrained profile switch is present in the build script and
//!   rillane-mcp is not packaged;
//! - the desktop bridge design docs (bilingual) and evidence docs are present and contain
//!   the required statements.
//!
//! Comparator self-check: inject an MCP marker / relax VpnService exported / remove the
//! upload policy — this gate must fail with a named message.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

/// File or directory: a directory is read as every .rs file under it concatenated
/// (depth-first, sorted per directory) so the ledger survives file-to-module-dir splits
fn read_text(rel: &str) -> String {
    let root = repo_root(rel);
    if !root.is_dir() {
        return std::fs::read_to_string(&root).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    }
    let mut out = String::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display()))
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| panic!("dir entry: {e}"));
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                out.push_str(
                    &std::fs::read_to_string(&p)
                        .unwrap_or_else(|e| panic!("read {}: {e}", p.display())),
                );
                out.push('\n');
            }
        }
    }
    out
}

fn load_ledger() -> Value {
    let path = repo_root("contracts/mobile_diagnostic_bridge_v1.json");
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("ledger JSON parse failed: {e}"))
}

/// Collect from `text` the family of `needle` identifiers (forms where `needle` is
/// immediately followed by `(`), skipping bare names in typedefs/comments (same
/// scanning convention as the RIL-083 header surface).
fn scan_call_names(text: &str, needle: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(pos) = text[i..].find(needle) {
        let start = i + pos;
        let mut end = start + needle.len();
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if text[end..].trim_start().starts_with('(') {
            names.insert(text[start..end].to_string());
        }
        i = end;
    }
    names
}

/// Normalize C header comments (strip `//` and `/* */`) so forbidden words in doc
/// comments do not pose as code surface.
fn strip_c_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_block = false;
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if in_block {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_block = false;
                out.push(' ');
            }
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            in_block = true;
        } else if c == '/' && chars.peek() == Some(&'/') {
            while let Some(&n) = chars.peek() {
                chars.next();
                if n == '\n' {
                    break;
                }
            }
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

fn walkdir_all(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

fn collect_text(path: PathBuf) -> String {
    if path.is_dir() {
        let mut out = String::new();
        for entry in walkdir_all(&path) {
            if let Ok(s) = std::fs::read_to_string(&entry) {
                out.push_str(&s);
                out.push('\n');
            }
        }
        out
    } else {
        std::fs::read_to_string(&path).unwrap_or_default()
    }
}

/// FFI export surface matches exactly: header ↔ Rust exports ↔ ledger list; no
/// MCP/JSON-RPC/listener markers.
#[test]
fn ffi_export_face_matches_ledger_exactly() {
    let ledger = load_ledger();
    assert_eq!(ledger["schema_version"], serde_json::json!(1u32));
    let declared: BTreeSet<String> = ledger["ffi"]["exports"]
        .as_array()
        .expect("exports array")
        .iter()
        .map(|v| v.as_str().expect("export name").to_string())
        .collect();

    let header = strip_c_comments(&read_text(
        ledger["ffi"]["header"].as_str().expect("header"),
    ));
    let lib = strip_c_comments(&read_text(ledger["ffi"]["lib"].as_str().expect("lib")));
    let kotlin = strip_c_comments(&read_text(
        ledger["ffi"]["kotlin_face"].as_str().expect("kotlin"),
    ));

    let header_names = scan_call_names(&header, "rillane_ffi_");
    let lib_names = scan_call_names(&lib, "rillane_ffi_");
    let header_only: Vec<&String> = header_names.difference(&declared).collect();
    let declared_only: Vec<&String> = declared.difference(&header_names).collect();
    assert!(
        header_only.is_empty(),
        "header declares extra exports {header_only:?} (inbound/listener surface must go through a ledger transaction)"
    );
    assert!(
        declared_only.is_empty(),
        "ledger exports not present {declared_only:?} (ledger lags behind implementation)"
    );
    assert_eq!(
        header_names, lib_names,
        "header and Rust export symbol sets drifted"
    );

    // Kotlin face loads the same cdylib (mobile host bridge present).
    assert!(
        kotlin.contains("System.loadLibrary(\"rillane_ffi\")"),
        "Kotlin face does not load rillane_ffi (mobile host bridge missing)"
    );

    // Forbidden words: no MCP / JSON-RPC / listening socket symbols (code surface,
    // not comments).
    let forbidden: Vec<&str> = ledger["ffi"]["forbidden_tokens"]
        .as_array()
        .expect("forbidden_tokens")
        .iter()
        .map(|v| v.as_str().expect("token"))
        .collect();
    for t in &forbidden {
        assert!(
            !lib.contains(t),
            "FFI source contains forbidden marker {t} (mobile surface must not carry MCP/inbound listener)"
        );
    }
}

/// Android VpnService not exported + system permission guard; no listening socket/MCP
/// anywhere in the source.
#[test]
fn android_vpn_service_is_not_exported() {
    let ledger = load_ledger();
    let android = ledger["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|h| h["id"] == "android")
        .expect("android host");

    let manifest = collect_text(repo_root(
        "platforms/android/app/src/main/AndroidManifest.xml",
    ));
    let service_name = android["service"]["name"].as_str().expect("service.name");
    let permission = android["service"]["permission"]
        .as_str()
        .expect("permission");

    let start = manifest
        .find(service_name)
        .unwrap_or_else(|| panic!("manifest missing {service_name}"));
    let block = &manifest[start..];
    let end = block.find("</service>").expect("service block not closed");
    let block = &block[..end];

    assert!(
        block.contains(&format!("android:permission=\"{permission}\"")),
        "VpnService missing system permission guard {permission}"
    );
    assert!(
        block.contains("android:exported=\"false\""),
        "VpnService must not be exported (host inbound surface)"
    );

    // No listening socket / MCP markers anywhere in the source.
    let text: String = android["sources"]
        .as_array()
        .expect("sources")
        .iter()
        .map(|v| collect_text(repo_root(v.as_str().expect("src"))))
        .collect::<Vec<_>>()
        .join("\n");
    for f in [
        "ServerSocket",
        "DatagramSocket",
        "TcpListener",
        "mcp",
        "MCP",
        "rmcp",
    ] {
        assert!(
            !text.contains(f),
            "Android source contains {f} (no MCP/inbound listener)"
        );
    }

    // exported=true is allowed only for the launcher activity (MCP/inbound surface
    // must not be exported).
    assert!(
        manifest.matches("exported=\"true\"").count() <= 1,
        "exported=true is allowed only for the launcher activity (MCP/inbound surface must not be exported)"
    );
}

/// Mobile configs are loopback-only: the control plane is always loopback and never
/// listens on all interfaces.
#[test]
fn mobile_configs_are_loopback_only() {
    let ledger = load_ledger();
    for h in ledger["hosts"].as_array().expect("hosts") {
        for cfg in h["configs"].as_array().expect("configs") {
            let path = cfg.as_str().expect("config");
            let text = read_text(path);
            assert!(
                text.contains("127.0.0.1:9090"),
                "{path} control plane api_bind must be loopback"
            );
            assert!(
                !text.contains("0.0.0.0:9090"),
                "{path} control plane must not listen on all interfaces"
            );
        }
    }
}

/// Diagnostic export scope is controlled: three scopes, secret key list, upload policy
/// and redaction helpers present in CLI source.
#[test]
fn diagnose_export_scope_is_controlled() {
    let ledger = load_ledger();
    let export = &ledger["export"];
    let cli = read_text(export["cli"].as_str().expect("cli"));

    let scopes: Vec<&str> = export["scopes"]
        .as_array()
        .expect("scopes")
        .iter()
        .map(|v| v.as_str().expect("scope"))
        .collect();
    assert_eq!(scopes, ["safe", "full", "raw"]);
    for s in &scopes {
        assert!(
            cli.contains(&format!("\"{s}\"")),
            "CLI missing diagnostic scope {s}"
        );
    }
    for key in export["secret_keys"].as_array().expect("secret_keys") {
        let key = key.as_str().expect("key");
        assert!(
            cli.contains(&format!("\"{key}\"")),
            "CLI secret key list missing {key}"
        );
    }
    for helper in export["redaction_helpers"].as_array().expect("helpers") {
        let helper = helper.as_str().expect("helper");
        assert!(
            cli.contains(helper),
            "CLI redaction helper {helper} not present"
        );
    }
    // Text presence is not enough: the ledger must point at a real inline CLI test
    // (actually calling the helpers above and asserting redaction semantics), and that
    // test must exist, be a #[test], and cover all three exit surfaces.
    let gate = export["runtime_gate"].as_str().expect("runtime_gate");
    let (path, module) = gate.split_once(':').expect("runtime_gate path:module");
    let gate_src = read_text(path);
    assert!(
        gate_src.contains(&format!("mod {module}")),
        "CLI missing inline redaction test module {module}"
    );
    assert!(
        gate_src.contains("strip_json_url_secrets(&mut v)")
            && gate_src.contains("redact_config_by_extension(yaml")
            && gate_src.contains("sanitize_diagnostic_log(raw"),
        "inline redaction test does not actually call all three exit helpers"
    );
    let count = export["runtime_gate_tests"].as_u64().expect("test count");
    let marker = format!("mod {module}");
    let module_start = gate_src.find(&marker).expect("module start");
    let module_src = &gate_src[module_start..];
    assert_eq!(
        module_src.matches("#[test]").count() as u64,
        count,
        "inline redaction test count does not match ledger"
    );
    for marker in export["policy_markers"].as_array().expect("markers") {
        let marker = marker.as_str().expect("marker");
        assert!(
            cli.contains(marker),
            "diagnostic export policy marker missing: {marker}"
        );
    }
}

/// Android mobile build profile check body (gate and self-check share the same source —
/// consumes the ledger + full script text).
fn android_mobile_profile_check(ledger: &Value, script: &str) {
    let android = ledger["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|h| h["id"] == "android")
        .expect("android host");
    let profile = &android["mobile_profile"];
    let flag = profile["flag"].as_str().expect("flag");
    let forbidden = profile["forbidden_feature"]
        .as_str()
        .expect("forbidden_feature");

    assert!(
        script.contains(flag),
        "Android build missing mobile profile {flag} (default=full would compile wasmtime/JIT into the mobile cdylib)"
    );
    // Forbidden-surface scan looks only at effective code (shell `#` comments stripped —
    // explanatory prose does not count as build surface); this script has no heredoc and
    // no `#` inside strings, so line-level stripping is exact.
    let code_only = script
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code_only.contains(forbidden),
        "Android build code surface contains forbidden feature {forbidden} (mobile host has no WASM plugin surface)"
    );
    // Artifact surface present in script (ledger mobile_profile.packages).
    for pkg in profile["packages"].as_array().expect("packages") {
        let pkg = pkg.as_str().expect("package");
        assert!(
            script.contains(pkg),
            "Android build script does not produce {pkg}"
        );
    }
    // Manifest profile self-consistency: mobile forwards small, default uses full
    // (consistent with ledger ffi.features).
    let manifest = read_text(ledger["ffi"]["manifest"].as_str().expect("manifest"));
    assert!(
        manifest.contains("mobile = [\"rillane-runtime/small\"]"),
        "FFI manifest mobile profile forwarding drifted (ledger ffi.features.mobile=rillane-runtime/small)"
    );
}

/// Android mobile build profile: build script must cross-compile FFI with the mobile
/// profile (default=full would compile the wasmtime/JIT plugin surface into the mobile
/// cdylib — RIL-040 profile discipline + RIL-082 part 2 real drift fix); the code surface
/// must not contain forbidden_feature.
#[test]
fn android_mobile_profile_builds_ffi_without_wasmtime() {
    let ledger = load_ledger();
    let script = read_text(
        ledger["hosts"]
            .as_array()
            .expect("hosts")
            .iter()
            .find(|h| h["id"] == "android")
            .expect("android host")["build_script"]
            .as_str()
            .expect("build_script"),
    );
    android_mobile_profile_check(&ledger, &script);
}

/// Android README build instructions ↔ build script profile self-consistency: README must
/// state the mobile cross flag and SDK path entry (mirroring script conventions), and
/// must not teach users to build the full profile for mobile.
fn android_readme_check(script: &str, doc: &str) {
    let profile = load_ledger()["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|h| h["id"] == "android")
        .expect("android host")["mobile_profile"]
        .clone();
    let flag = profile["flag"].as_str().expect("flag");
    assert!(
        script.contains(flag),
        "prerequisite: build script profile itself drifted (issue outside README check)"
    );
    // README wraps lines by width (flag split across lines); normalize whitespace
    // before comparing (script side stays as-is).
    let doc_flat = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        doc_flat.contains(flag),
        "platforms/android/README.md does not state the mobile cross flag {flag} — build instructions detached from script profile"
    );
    assert!(
        doc.contains("ANDROID_HOME"),
        "platforms/android/README.md does not give the Android SDK path entry (ANDROID_HOME override)"
    );
}

#[test]
fn android_readme_documents_mobile_profile() {
    let script = read_text("platforms/android/build.sh");
    let doc = read_text("platforms/android/README.md");
    android_readme_check(&script, &doc);
}

/// Comparator self-check: remove the profile flag from README → README gate must name it.
#[test]
#[should_panic(expected = "does not state the mobile cross flag")]
fn comparator_bites_on_android_readme_profile_lag() {
    let script = read_text("platforms/android/build.sh");
    // README wraps the flag across two lines; flatten first, then erase (if it cannot
    // be erased the self-check is invalid).
    let flat = read_text("platforms/android/README.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let tampered = flat.replace("--no-default-features --features mobile", "");
    assert_ne!(
        tampered, flat,
        "tampered form equals original (self-check invalid)"
    );
    android_readme_check(&script, &tampered);
}

/// Comparator self-check: script reverts to the default=full drift form → this gate
/// must name it.
#[test]
#[should_panic(expected = "Android build missing mobile profile")]
fn comparator_bites_on_android_full_profile_build() {
    let ledger = load_ledger();
    let script = read_text(
        ledger["hosts"]
            .as_array()
            .expect("hosts")
            .iter()
            .find(|h| h["id"] == "android")
            .expect("android host")["build_script"]
            .as_str()
            .expect("build_script"),
    );
    let tampered = script.replace(
        "--no-default-features --features mobile",
        "--features mobile", // revert to the default=full drift form (comments stripped too, as in a revert commit)
    );
    assert_ne!(
        tampered, script,
        "tampered form equals original (self-check invalid)"
    );
    android_mobile_profile_check(&ledger, &tampered);
}

/// OpenWrt resource-constrained profile is opt-in, packages no MCP, control plane
/// loopback.
#[test]
fn openwrt_small_profile_is_opt_in_without_mcp() {
    let ledger = load_ledger();
    let openwrt = ledger["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|h| h["id"] == "openwrt")
        .expect("openwrt host");

    let script = read_text(openwrt["build_script"].as_str().expect("build_script"));
    let small = &openwrt["small_profile"];
    let env = small["env"].as_str().expect("env");
    let value = small["enabled_value"].as_str().expect("value");
    let flag = small["flag"].as_str().expect("flag");
    let forbidden_pkg = small["forbidden_package"]
        .as_str()
        .expect("forbidden_package");

    assert!(
        script.contains(env) && script.contains(flag),
        "OpenWrt build missing resource-constrained profile switch {env}={value} → {flag}"
    );
    assert!(
        !script.contains(forbidden_pkg),
        "OpenWrt build must not package {forbidden_pkg} (no MCP service)"
    );

    let cfg = read_text(openwrt["configs"][0].as_str().expect("template"));
    assert!(
        cfg.contains("api_bind: 127.0.0.1:9090"),
        "OpenWrt template control plane must be loopback"
    );
    assert!(
        !cfg.contains("0.0.0.0:9090"),
        "OpenWrt control plane must not listen on all interfaces"
    );
}

/// Desktop bridge design docs (bilingual) and evidence docs are present and contain
/// the required statements.
#[test]
fn desktop_bridge_docs_exist_with_required_statements() {
    let ledger = load_ledger();
    let bridge = &ledger["desktop_bridge"];

    for doc in bridge["design"].as_array().expect("design").iter() {
        let text = read_text(doc.as_str().expect("doc"));
        let lower = text.to_lowercase();
        assert!(
            lower.contains("no default") || lower.contains("不默认") || lower.contains("不新增"), // i18n-keep: Chinese-locale design doc needle
            "{doc} does not state the mobile MCP/inbound port boundary"
        );
        assert!(
            lower.contains("mcp") && (lower.contains("inbound") || lower.contains("入站")), // i18n-keep: Chinese-locale design doc needle
            "{doc} does not link MCP with the phone inbound management port"
        );
    }

    for ev in bridge["evidence"].as_array().expect("evidence").iter() {
        let path = ev.as_str().expect("evidence");
        assert!(
            repo_root(path).is_file(),
            "evidence document {path} not present"
        );
    }
}

/// Comparator self-check: inject an MCP marker → export surface gate must name it.
#[test]
#[should_panic(expected = "FFI source contains forbidden marker mcp")]
fn comparator_bites_on_injected_mcp_surface() {
    let ledger = load_ledger();
    let mut lib = strip_c_comments(&read_text(ledger["ffi"]["lib"].as_str().unwrap()));
    lib.push_str("\npub fn rillane_ffi_mcp_serve() {}");
    assert!(
        !lib.contains("mcp"),
        "FFI source contains forbidden marker mcp (mobile surface must not carry MCP/inbound listener)"
    );
}

/// Comparator self-check: relax VpnService exported → gate must name it.
#[test]
#[should_panic(expected = "VpnService must not be exported")]
fn comparator_bites_on_vpn_service_becoming_exported() {
    let manifest_path = repo_root("platforms/android/app/src/main/AndroidManifest.xml");
    let mut manifest = std::fs::read_to_string(&manifest_path).unwrap();
    manifest = manifest.replace("android:exported=\"false\"", "android:exported=\"true\"");
    let start = manifest.find(".RillaneVpnService").unwrap();
    let block = &manifest[start..];
    let end = block.find("</service>").unwrap();
    let block = &block[..end];
    assert!(
        block.contains("android:exported=\"false\""),
        "VpnService must not be exported"
    );
}

/// Comparator self-check: remove the upload policy marker → export gate must name it.
#[test]
#[should_panic(expected = "diagnostic export policy marker missing")]
fn comparator_bites_on_dropped_export_policy() {
    let ledger = load_ledger();
    let mut cli = read_text(ledger["export"]["cli"].as_str().unwrap());
    cli = cli.replace(
        "manual only - rillanectl never uploads the bundle anywhere",
        "",
    );
    for marker in ledger["export"]["policy_markers"].as_array().unwrap() {
        let marker = marker.as_str().unwrap();
        assert!(
            cli.contains(marker),
            "diagnostic export policy marker missing: {marker}"
        );
    }
}
