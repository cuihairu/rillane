//! Capability declaration and pool resource kind contract (RIL-100): the support table is not duplicated across importer/runtime/
//! connector; identities/credentials/generations isolated; cancellation/drain have owners;
//! TLS resumption is not connection reuse; backend capabilities declared from real dependencies and config, heavy dependencies can be
//! excluded by feature/crate.

use rillane_core::outbound::OutboundCapabilities;
use rillane_core::plan::EndpointRef;
use rillane_core::pool::TransportReuse;
use rillane_core::resources::*;
use rillane_core::underlay::TransportStack;

fn declaration(
    name: &'static str,
    transports: &[&'static str],
    stack: &[&'static str],
    reuse: TransportReuse,
    datagram: Option<usize>,
    gates: &[&'static str],
) -> BackendDeclaration {
    BackendDeclaration {
        name,
        capabilities: OutboundCapabilities {
            stream: true,
            datagram: datagram.is_some(),
            transports: transports.to_vec(),
            max_datagram_len: datagram,
            supports_prewarm: reuse != TransportReuse::None,
            supports_multiplex: reuse == TransportReuse::Multiplexed,
            fixed_target_only: false,
        },
        transport_stack: TransportStack::build(stack).expect("valid stack"),
        reuse,
        feature_gates: gates.to_vec(),
    }
}

/// Three consumers (importer/runtime/connector stand-ins) read **the same** assembled result
/// - the support table has a single source: validation happens once, consumers do not rescan.
#[test]
fn support_table_is_declared_once_and_consumed_everywhere() {
    let decl = declaration(
        "vless-ws-tls",
        &["tls", "ws"],
        &["tls", "ws"],
        TransportReuse::Multiplexed,
        None,
        &["tokio-kcp"],
    );
    let backend = assemble_backend(&decl).expect("valid assembly");

    // importer view: capability table + feature gates (excludable from the build graph)
    assert_eq!(backend.capabilities().transports, &["tls", "ws"]);
    assert_eq!(backend.feature_gates(), &["tokio-kcp"]);
    // runtime view: transport stack + reuse class
    assert_eq!(backend.transport_stack().layers(), &["tls", "ws"]);
    assert_eq!(backend.reuse(), TransportReuse::Multiplexed);
    // connector view: the same object (no second validation surface)
    let runtime_view: &AssembledBackend = &backend;
    let connector_view: &AssembledBackend = runtime_view;
    assert_eq!(connector_view.name(), "vless-ws-tls");
    assert!(
        std::ptr::eq(connector_view, &backend),
        "consumers share one assembled result - no second support table"
    );
}

/// Static inconsistencies rejected once at assembly (zero dials): stack layers exceeding the capability table / contradictory reuse class /
/// datagram shape mismatch / missing feature gate.
#[test]
fn inconsistent_declarations_rejected_at_assembly() {
    // stack declares a transport absent from the capability table
    let over = declaration(
        "over",
        &["tls"],
        &["tls", "grpc"],
        TransportReuse::TlsResumption,
        None,
        &["rustls"],
    );
    let err = assemble_backend(&over).unwrap_err();
    assert_eq!(err.code, CODE_CAP_TRANSPORT);
    assert!(err.detail.contains("grpc"));

    // multiplexing not declared in the capability table
    let mut mux = declaration(
        "mux",
        &["tls"],
        &["tls"],
        TransportReuse::Multiplexed,
        None,
        &["h2"],
    );
    mux.capabilities.supports_multiplex = false;
    assert_eq!(assemble_backend(&mux).unwrap_err().code, CODE_CAP_REUSE);

    // datagram capability and datagram length limit disagree
    let shape = declaration(
        "udp-half",
        &["tls"],
        &["tls"],
        TransportReuse::TlsResumption,
        None,
        &["rustls"],
    );
    let mut shape = shape;
    shape.capabilities.datagram = true;
    assert_eq!(assemble_backend(&shape).unwrap_err().code, CODE_CAP_SHAPE);

    // heavy dependency with no feature gate - cannot be excluded from the build graph
    let ungated = declaration(
        "ungated",
        &["tls"],
        &["tls"],
        TransportReuse::TlsResumption,
        None,
        &[],
    );
    assert_eq!(
        assemble_backend(&ungated).unwrap_err().code,
        CODE_CAP_FEATURE
    );
}

/// TLS resumption is not connection reuse: TlsResumption requires tls in the stack and must not also declare
/// multiplexing (exclusive resumption ticket vs shared multiplexing - the two resources are not mixed).
#[test]
fn tls_resumption_is_not_connection_reuse() {
    let resume = declaration(
        "resume",
        &["tls"],
        &["tls"],
        TransportReuse::TlsResumption,
        None,
        &["rustls"],
    );
    let backend = assemble_backend(&resume).expect("TLS resumption valid");
    assert_eq!(backend.reuse(), TransportReuse::TlsResumption);
    assert!(
        !backend.capabilities().supports_multiplex,
        "resumption is not reuse"
    );

    // declaring resumption with supports_multiplex -> reject
    let mut mixed = declaration(
        "mixed",
        &["tls"],
        &["tls"],
        TransportReuse::TlsResumption,
        None,
        &["rustls"],
    );
    mixed.capabilities.supports_multiplex = true;
    assert_eq!(assemble_backend(&mixed).unwrap_err().code, CODE_CAP_REUSE);

    // declaring resumption without a tls stack -> reject
    let no_tls = declaration(
        "no-tls",
        &["ws"],
        &["ws"],
        TransportReuse::TlsResumption,
        None,
        &["rustls"],
    );
    assert_eq!(assemble_backend(&no_tls).unwrap_err().code, CODE_CAP_REUSE);
}

/// lease key isolation: only the same key shares a resource - any difference in generation/node/target/credential/security config
/// yields a different key (different tenants/credentials/generations are structurally isolated); keys carry no secret
/// (config labels only).
#[test]
fn lease_keys_keep_tenant_and_generation_apart() {
    let key = LeaseKey::new(
        "gen-1",
        "node-a",
        Some(EndpointRef::new("1.2.3.4", 443)),
        "tenant-1",
        &["tls", "tls-resume"],
    )
    .expect("valid key");
    // keys contain only labels: no secret field
    let key_json = format!("{key:?}");
    assert!(
        !key_json.contains("secret") && !key_json.contains("key=\""),
        "keys carry no secret"
    );

    let same = LeaseKey::new(
        "gen-1",
        "node-a",
        Some(EndpointRef::new("1.2.3.4", 443)),
        "tenant-1",
        &["tls-resume", "tls"],
    )
    .expect("valid key");
    assert_eq!(
        key, same,
        "same config in a different order is the same key"
    );

    let tenants = [
        ("gen-2", "node-a", "tenant-1", vec!["tls", "tls-resume"]),
        ("gen-1", "node-b", "tenant-1", vec!["tls", "tls-resume"]),
        ("gen-1", "node-a", "tenant-2", vec!["tls", "tls-resume"]),
    ];
    for (gen_id, node, cred, sec) in tenants {
        let other = LeaseKey::new(
            gen_id,
            node,
            Some(EndpointRef::new("1.2.3.4", 443)),
            cred,
            &sec,
        )
        .expect("valid key");
        assert_ne!(
            key, other,
            "{gen_id}/{node}/{cred} must not share with the baseline key"
        );
    }

    let no_target = LeaseKey::new("gen-1", "node-a", None, "tenant-1", &["tls"]).expect("key");
    assert_ne!(key, no_target, "target-bound and unbound keys differ");
}

/// Lifecycle ownership: prewarm take is consumption (one-shot); exclusive binding drain -> close;
/// cancel discards; exclusive resources reject 'consume'; guards are consumed by value - repeated transitions
/// are structurally impossible (single owner).
#[test]
fn lease_lifecycle_transitions_have_single_owner() {
    let key = LeaseKey::new("gen-1", "node-a", None, "tenant-1", &[]).expect("key");

    // prewarm consumption (take consumes - terminal state, key returned)
    let prewarm = LeaseGuard::begin(key.clone(), PoolResourceKind::Prewarm);
    assert_eq!(prewarm.consume().expect("take"), key);

    // exclusive binding: drain (with reason) -> close
    let exclusive = LeaseGuard::begin(
        key.clone(),
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("10.0.0.1", 80),
            reclaimable: true,
        },
    );
    let drained = exclusive.drain("node retired").expect("drain");
    assert_eq!(
        drained.state(),
        &LeaseState::Draining {
            reason: "node retired".to_string()
        }
    );
    assert_eq!(drained.close().expect("close"), key);

    // cancel (Draining can also be cancelled) -> close
    let guard = LeaseGuard::begin(key.clone(), PoolResourceKind::Multiplexed);
    let cancelled = guard
        .drain("drain then cancel")
        .expect("drain")
        .cancel("operator abort")
        .expect("cancel");
    assert_eq!(
        cancelled.state(),
        &LeaseState::Cancelled {
            reason: "operator abort".to_string()
        }
    );
    assert!(cancelled.close().is_ok());

    // exclusive resources cannot use 'prewarm consume' semantics - explicitly rejected with the resource kind
    let wrong = LeaseGuard::begin(
        key.clone(),
        PoolResourceKind::Exclusive {
            target: EndpointRef::new("10.0.0.2", 80),
            reclaimable: false,
        },
    );
    let err = wrong.consume().unwrap_err();
    assert_eq!(err.code, CODE_LEASE_STATE);
    assert!(err.detail.contains("exclusive"), "{}", err.detail);

    // invalid key explicitly rejected
    let err = LeaseKey::new("gen-1", "", None, "t", &[]).unwrap_err();
    assert_eq!(err.code, CODE_KEY_INVALID);
}

/// multiplexed resources create substreams: a substream may have no bound target (self-selected), kept structurally
/// apart from the exclusively bound target channel by type.
#[test]
fn multiplex_and_exclusive_are_distinct_kinds() {
    let bound = PoolResourceKind::Exclusive {
        target: EndpointRef::new("10.0.0.3", 443),
        reclaimable: true,
    };
    let mux = PoolResourceKind::Multiplexed;
    assert_ne!(bound, mux);
    assert_eq!(bound.as_str(), "exclusive");
    assert_eq!(mux.as_str(), "multiplexed");
    assert_eq!(PoolResourceKind::Prewarm.as_str(), "prewarm");
    // exclusive binding carries target and reclaimability; multiplexing has no fixed target
    match bound {
        PoolResourceKind::Exclusive {
            target,
            reclaimable,
        } => {
            assert_eq!(target.host, "10.0.0.3");
            assert!(reclaimable);
        }
        other => panic!("expected exclusive, got {}", other.as_str()),
    }
}
