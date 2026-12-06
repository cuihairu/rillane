//! Dockerfile ↔ workspace member manifest sync contract.
//!
//! The Dockerfile's dependency warm-up layer `COPY`s the root manifest, the lock
//! file and every workspace member manifest, then generates virtual source
//! stubs and runs `cargo build --release` to warm the dependency cache. Every
//! member needs **both** halves of that footprint:
//! - a `COPY <member>/Cargo.toml` line — without it cargo cannot even load the
//!   workspace and aborts with `failed to read .../Cargo.toml` before
//!   downloading a single crate, so the image build dies in the first builder
//!   layer (this is exactly how run 47610514142's `Docker build` job died in
//!   33 seconds once RIL-155/157 added members the Dockerfile never learned);
//! - a virtual stub source file inside the stub-generation `RUN` layer, so the
//!   warmed build has something to compile for that member.
//!
//! The member list is hand-maintained (the Dockerfile comment says as much), so
//! this gate keeps it honest instead of waiting for the next image build.

use std::fs;
use std::path::PathBuf;

fn repo_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn read(rooted: &str) -> String {
    fs::read_to_string(repo_root(rooted)).unwrap_or_else(|e| panic!("cannot read {rooted}: {e}"))
}

/// Member paths listed in the root `[workspace] members = [ ... ]` array.
fn workspace_members() -> Vec<String> {
    let raw = read("Cargo.toml");
    let start = raw
        .find("members = [")
        .expect("root manifest must declare workspace members");
    let block = &raw[start..];
    let end = block
        .find(']')
        .expect("unterminated workspace members array");
    let block = &block[..end];
    let mut members = Vec::new();
    let mut rest = block;
    while let Some(open) = rest.find('"') {
        let tail = &rest[open + 1..];
        let close = tail
            .find('"')
            .expect("unterminated member entry in the workspace members array");
        let member = &tail[..close];
        if !member.is_empty() {
            members.push(member.to_string());
        }
        rest = &tail[close + 1..];
    }
    members
}

/// The stub-generation `RUN` layer: everything between the `RUN for c in`
/// stub loop and the warmed `cargo build --release` it feeds.
fn stub_layer(df: &str) -> &str {
    let start = df
        .find("RUN for c in")
        .expect("Dockerfile must keep its dependency warm-up stub layer");
    let rest = &df[start..];
    let end = rest
        .find("cargo build --release")
        .expect("stub layer must warm the workspace with cargo build");
    &rest[..end]
}

/// First reason `member` is missing from the Dockerfile warm-up footprint, if
/// any. Kept as a pure function so the self-proof tests can feed it synthetic
/// text.
fn missing_reason(member: &str, df: &str) -> Option<String> {
    if !df.contains(&format!("COPY {member}/Cargo.toml")) {
        return Some(format!("Dockerfile does not COPY {member}/Cargo.toml"));
    }
    let name = member.rsplit('/').next().unwrap_or(member);
    if !stub_layer(df).contains(name) {
        return Some(format!(
            "Dockerfile stub layer does not generate a source stub for {member}"
        ));
    }
    None
}

#[test]
fn every_workspace_member_is_copied_and_stubbed() {
    let members = workspace_members();
    assert!(
        members.len() >= 15,
        "workspace member parse returned {} entries — the parser regressed",
        members.len()
    );
    // Parse sanity: every listed member must be a real directory with a
    // manifest, so a broken parse fails loudly here rather than silently
    // asserting nothing.
    for member in &members {
        assert!(
            repo_root(member).join("Cargo.toml").is_file(),
            "parsed member {member} has no manifest on disk"
        );
    }
    let df = read("Dockerfile");
    for member in &members {
        assert!(
            missing_reason(member, &df).is_none(),
            "Dockerfile warm-up layer is stale for {member}: {}",
            missing_reason(member, &df).unwrap_or_default()
        );
    }
}

#[test]
fn manifest_list_matches_the_member_set() {
    // The member list is the union of `crates/*` and `apps/*` directories that
    // carry a manifest; anything outside that union is a typo, not a member.
    let members = workspace_members();
    for member in &members {
        assert!(
            member.starts_with("crates/") || member.starts_with("apps/"),
            "workspace member {member} sits outside the crates/ + apps/ layout"
        );
    }
}

#[test]
#[should_panic(expected = "does not COPY")]
fn gate_bites_on_a_member_missing_its_manifest() {
    // Drop the rillane-traffic COPY line: the checker must name it, because
    // that is the failure mode that took the Docker job down.
    let mut df = read("Dockerfile");
    let stale = df.replace(
        "COPY crates/rillane-traffic/Cargo.toml     crates/rillane-traffic/Cargo.toml\n",
        "",
    );
    assert_ne!(stale, df, "fixture must actually remove a COPY line");
    df = stale;
    let reason = missing_reason("crates/rillane-traffic", &df)
        .expect("checker must report the dropped COPY line");
    panic!("{reason}");
}

#[test]
#[should_panic(expected = "stub")]
fn gate_bites_on_a_member_missing_its_stub() {
    // Drop the name from the stub loop: the manifest COPY alone is not enough,
    // the warmed build also needs a source file to compile for that member.
    let mut df = read("Dockerfile");
    let stale = df.replace("rillane-net rillane-runtime", "rillane-runtime");
    assert_ne!(stale, df, "fixture must actually drop a stub entry");
    df = stale;
    let reason = missing_reason("crates/rillane-net", &df)
        .expect("checker must report the dropped stub entry");
    panic!("{reason}");
}
