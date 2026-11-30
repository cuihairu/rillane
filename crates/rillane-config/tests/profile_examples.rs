//! P2-3 scenario-profiles.md §7-6 (M1): all three sample profiles are runnable --
//! the three examples/profile-*.yaml files go through the full `load_from_path`
//! chain (including `apply_profile` expansion), and pin the "policy blocks only"
//! stance (the control/telemetry/ingress/egress blocks are identical in all three).

use rillane_config::{ProfileKind, RillaneConfig};

fn examples_dir() -> String {
    std::env::var("CARGO_MANIFEST_DIR")
        .map(|d| format!("{d}/../../examples"))
        .expect("CARGO_MANIFEST_DIR should exist")
}

fn load(name: &str) -> RillaneConfig {
    let path = format!("{}/{name}", examples_dir());
    RillaneConfig::load_from_path(&path)
        .unwrap_or_else(|e| panic!("{name} should load and expand: {e:#}"))
}

/// Stance 1: each of the three examples goes through load_from_path (same entry
/// point as rillaned) for parsing + expansion.
#[test]
fn three_examples_load_and_expand() {
    let proxy = load("profile-proxy.yaml");
    let game = load("profile-game.yaml");
    let web = load("profile-web.yaml");

    assert_eq!(proxy.profile, Some(ProfileKind::Proxy));
    assert_eq!(game.profile, Some(ProfileKind::Game));
    assert_eq!(web.profile, Some(ProfileKind::Web));

    // proxy: auto group + cn rule; obfs/pool untouched
    assert_eq!(proxy.routing.groups[0].name, "auto");
    assert_eq!(proxy.routing.rules[0].name, "cn");
    assert_eq!(proxy.obfuscation, None);
    assert_eq!(proxy.egress_pool, None);

    // game: game-auto group with slo + domain-template rules + obfs bucket +
    // explicit long UDP session
    assert_eq!(game.routing.groups[0].name, "game-auto");
    assert!(
        game.routing.groups[0].slo.is_some(),
        "game has a scheduling target"
    );
    assert!(
        game.routing.rules.len() >= 8,
        "game platform domain templates"
    );
    let obfs = game.obfuscation.as_ref().expect("game expands obfuscation");
    assert!(obfs.enabled);
    let padding = obfs.padding.as_ref().expect("bucket inline padding");
    assert_eq!(padding.mode, "bucket");
    // P2-4 M2: the game preset also starts timing jitter
    assert_eq!(
        obfs.timing.as_ref().map(|t| (t.mode.as_str(), t.fixed_ms)),
        Some(("fixed", 10))
    );
    assert_eq!(
        obfs.middleware,
        vec!["padding".to_string(), "timing".to_string()]
    );
    assert!(
        game.udp.enabled,
        "game example explicitly carries UDP (§9-1)"
    );
    assert_eq!(game.udp.session_lifetime_secs, Some(3600));
    assert_eq!(game.egress_pool, None);

    // web: web-auto group + cn rule + pool enabled; obfs/udp untouched
    assert_eq!(web.routing.groups[0].name, "web-auto");
    assert_eq!(web.routing.rules[0].name, "cn");
    assert_eq!(web.obfuscation, None);
    let pool = web.egress_pool.as_ref().expect("web expands egress pool");
    assert!(pool.enabled);
    assert!(!web.udp.enabled, "web does not touch udp (off by default)");
}

/// Stance 2: the three examples differ only in policy blocks --
/// control/telemetry/ingress/egress are identical.
#[test]
fn examples_differ_only_in_policy_blocks() {
    let proxy = load("profile-proxy.yaml");
    let game = load("profile-game.yaml");
    let web = load("profile-web.yaml");

    assert_eq!(proxy.control, game.control);
    assert_eq!(proxy.control, web.control);
    assert_eq!(proxy.telemetry, game.telemetry);
    assert_eq!(proxy.telemetry, web.telemetry);
    assert_eq!(proxy.ingress, game.ingress);
    assert_eq!(proxy.ingress, web.ingress);
    assert_eq!(proxy.egress, game.egress);
    assert_eq!(proxy.egress, web.egress);
    assert_eq!(proxy.network, game.network);
    assert_eq!(proxy.network, web.network);

    // Each policy surface stays in its own place: game's explicit udp block
    // does not leak into the other two (all other fields at defaults)
    assert_eq!(proxy.udp, rillane_config::UdpConfig::default());
    assert_eq!(web.udp, proxy.udp);
    assert_eq!(
        game.udp,
        rillane_config::UdpConfig {
            enabled: true,
            session_idle_secs: 300,
            session_lifetime_secs: Some(3600),
            ..rillane_config::UdpConfig::default()
        }
    );
}
