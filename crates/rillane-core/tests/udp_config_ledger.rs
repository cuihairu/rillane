//! UDP config/key/ledger/metrics/inner unit tests (coverage batch: these submodules were previously at 0%).
//! Pure logic surface: validate constraints, sticky key normalization, ledger O7 recovery and chain failures, table metric buckets.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use rillane_core::udp::{
    Dir, DropReason, ExpireReason, ProcessIdentity, SessionLedger, TableMetrics, UdpSessionConfig,
    UdpSessionKey,
};
use rillane_core::{FailureType, FlowId, RouteDecision, RoutePath, RouteType, SessionStatus};

fn client(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

// ---------- UdpSessionConfig::validate ----------

#[test]
fn udp_config_default_passes_validation() {
    let cfg = UdpSessionConfig::default();
    cfg.validate().expect("default config must be valid");
    assert_eq!(cfg.mapping_idle, Duration::from_secs(60));
    assert_eq!(cfg.session_idle, Duration::from_secs(180));
    assert_eq!(cfg.sweep_interval, Duration::from_secs(15));
    assert_eq!(cfg.max_sessions, 4096);
    assert_eq!(cfg.max_mappings, 256);
    assert_eq!(cfg.downlink_capacity, 64);
    assert!(cfg.session_max_lifetime.is_none());
}

#[test]
fn udp_config_validate_rejects_each_zero_field() {
    let bad = UdpSessionConfig {
        mapping_idle: Duration::from_secs(0),
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err(), "mapping_idle=0 must be rejected");

    let bad = UdpSessionConfig {
        session_idle: Duration::from_secs(0),
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err());

    let bad = UdpSessionConfig {
        sweep_interval: Duration::from_millis(0),
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err());

    let bad = UdpSessionConfig {
        max_sessions: 0,
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err());

    let bad = UdpSessionConfig {
        max_mappings: 0,
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err());

    let bad = UdpSessionConfig {
        downlink_capacity: 0,
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err());

    // lifetime < idle must be rejected; >= idle is valid
    let bad = UdpSessionConfig {
        session_max_lifetime: Some(Duration::from_secs(10)),
        ..UdpSessionConfig::default()
    };
    assert!(bad.validate().is_err());
    let good = UdpSessionConfig {
        session_max_lifetime: Some(Duration::from_secs(180)),
        ..UdpSessionConfig::default()
    };
    good.validate().expect("lifetime == idle should be valid");
}

// ---------- UdpSessionKey ----------

#[test]
fn udp_key_normalizes_user_and_distinguishes_dimensions() {
    use std::collections::HashSet;

    let base = UdpSessionKey::new(client(5000));
    assert_eq!(base.user, None);
    assert_eq!(base.process, None);

    let named = base
        .clone()
        .with_user(Some("Alice".into()))
        .with_process(Some(ProcessIdentity {
            pid: 7,
            name: "game".into(),
        }));
    // user names are normalized to lowercase
    assert_eq!(named.user.as_deref(), Some("alice"));
    assert_eq!(named.process.as_ref().unwrap().pid, 7);
    // None user stays None through with_user
    assert_eq!(base.clone().with_user(None).user, None);
    assert_eq!(base.clone().with_process(None).process, None);

    // any present dimension participates in equality/hashing
    let mut set = HashSet::new();
    set.insert(base.clone());
    set.insert(named.clone());
    assert_eq!(set.len(), 2);
    // lowercase normalization merges keys: alice and ALICE are the same key
    set.insert(named.clone().with_user(Some("ALICE".into())));
    assert_eq!(set.len(), 2, "alice/ALICE should normalize to one key");
    // different ports mean different sessions
    set.insert(UdpSessionKey::new(client(5001)));
    assert_eq!(set.len(), 3);
}

// ---------- SessionLedger (O7 recovery / chain failures / route history) ----------

fn direct_decision(node: &str, reason: Option<&str>) -> RouteDecision {
    RouteDecision {
        path: RoutePath::Direct {
            node: node.to_string(),
        },
        reason: reason.map(String::from),
        route_type: RouteType::Standard,
    }
}

#[test]
fn ledger_counts_packets_and_recovers_via_o7() {
    let ledger = SessionLedger::create(FlowId::new());
    // a new session is Initializing; the first packet triggers O7 recovery to Active
    assert_eq!(ledger.status(), SessionStatus::Initializing);
    ledger.on_packet(Dir::Up, 100);
    ledger.on_packet(Dir::Down, 900);
    ledger.on_packet(Dir::Down, 10);

    let usage = ledger.usage();
    assert_eq!(usage.bytes_uploaded, 100);
    assert_eq!(usage.bytes_downloaded, 910);
    assert_eq!(usage.packets_count, 3);
    assert_eq!(ledger.status(), SessionStatus::Active);

    // Failed -> a new packet recovers Active (UDP chain failure is degradable, not terminal)
    ledger.on_error(FailureType::Timeout);
    assert_eq!(ledger.status(), SessionStatus::Failed);
    ledger.on_packet(Dir::Up, 1);
    assert_eq!(ledger.status(), SessionStatus::Active);
}

#[test]
fn ledger_route_history_and_chain_events() {
    let ledger = SessionLedger::create(FlowId::new());

    // no attached chain: a chain failure is unrelated to this session -> None
    assert!(ledger
        .on_link_failure("chain-a", &["node-a".to_string()])
        .is_none());

    ledger.attach_chain("chain-a");
    ledger.on_route_changed(&direct_decision("node-a", Some("first pick")));
    assert_eq!(ledger.current_path(), vec!["node-a".to_string()]);

    // attached chain failure: records a Route failure and returns failed nodes (the table revokes mappings accordingly)
    let revoked = ledger
        .on_link_failure("chain-a", &["node-a".to_string(), "node-b".to_string()])
        .expect("attached chain failure must return nodes to revoke");
    assert_eq!(revoked, vec!["node-a".to_string(), "node-b".to_string()]);
    assert_eq!(ledger.status(), SessionStatus::Failed);

    // other chain failures are unrelated to this session
    assert!(ledger
        .on_link_failure("chain-b", &["node-x".to_string()])
        .is_none());

    // a decision without a reason yields an empty string, no panic
    ledger.on_route_changed(&direct_decision("node-c", None));
    assert_eq!(ledger.current_path(), vec!["node-c".to_string()]);
}

// ---------- TableMetrics ----------

#[test]
fn table_metrics_buckets_drops_expires_and_bytes() {
    let m = TableMetrics::new();
    m.drop_inc(DropReason::SessionLimit);
    m.drop_inc(DropReason::SessionLimit);
    m.drop_inc(DropReason::MappingLimit);
    m.drop_inc(DropReason::NoBinding);
    m.drop_inc(DropReason::ShuttingDown);
    m.drop_inc(DropReason::SendFailed);
    m.drop_inc(DropReason::DownlinkFull);

    assert_eq!(m.drop_count(DropReason::SessionLimit), 2);
    assert_eq!(m.drop_count(DropReason::MappingLimit), 1);
    assert_eq!(m.drop_count(DropReason::NoBinding), 1);
    assert_eq!(m.drop_count(DropReason::ShuttingDown), 1);
    assert_eq!(m.drop_count(DropReason::SendFailed), 1);
    assert_eq!(m.drop_count(DropReason::DownlinkFull), 1);

    m.expired_inc(ExpireReason::Idle);
    m.expired_inc(ExpireReason::Lifetime);
    m.expired_inc(ExpireReason::Revoked);
    assert_eq!(m.expired_count(ExpireReason::Idle), 1);
    assert_eq!(m.expired_count(ExpireReason::Lifetime), 1);
    assert_eq!(m.expired_count(ExpireReason::Revoked), 1);

    m.count_bytes(Dir::Up, 111);
    m.count_bytes(Dir::Down, 222);
    assert_eq!(m.bytes_up(), 111);
    assert_eq!(m.bytes_down(), 222);

    // default equals new: zero values
    let d = TableMetrics::default();
    assert_eq!(d.bytes_up(), 0);
    assert_eq!(d.drop_count(DropReason::SessionLimit), 0);
}
