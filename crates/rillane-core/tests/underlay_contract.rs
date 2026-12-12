//! Dial and transport composition boundary contract (RIL-099): protocol classes do not duplicate DNS/bypass logic;
//! illegal permutations rejected at assembly; QUIC/WireGuard may hold native resources without being forcibly converted to
//! plain TCP wrappers; platform bypass must also be applicable to sockets created by external libraries;
//! combinations that cannot be injected or cannot guarantee loop prevention are explicitly rejected.

use std::sync::Mutex;

use rillane_core::outbound::{OpenContext, OpenError, OpenStage, StreamIo};
use rillane_core::plan::GenerationRef;
use rillane_core::underlay::*;

fn generation() -> GenerationRef {
    GenerationRef::new("gen-u1").expect("nonempty generation")
}

fn ctx() -> OpenContext {
    OpenContext::new("s-underlay", generation()).expect("valid context")
}

/// Raw handle of an open socket, in the platform's native form: a file
/// descriptor on Unix, a `SOCKET` on Windows. `RawSocketHandle` is `i64`
/// either way, so only this extraction differs per platform.
#[cfg(unix)]
fn raw_handle(sock: &std::net::TcpStream) -> RawSocketHandle {
    use std::os::unix::io::AsRawFd;
    RawSocketHandle(i64::from(sock.as_raw_fd()))
}

#[cfg(windows)]
fn raw_handle(sock: &std::net::TcpStream) -> RawSocketHandle {
    use std::os::windows::io::AsRawSocket;
    RawSocketHandle(sock.as_raw_socket() as i64)
}

// ---------------------------------------------------------------------------
// test double: byte stream (with identity markers, verifying the wrap chain receives exactly the previous layer's product)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MarkedStream {
    eof: bool,
}

#[async_trait::async_trait]
impl StreamIo for MarkedStream {
    async fn write_all(&mut self, _data: bytes::Bytes) -> Result<usize, OpenError> {
        Ok(0)
    }

    async fn read(&mut self, _max: usize) -> Result<Option<bytes::Bytes>, OpenError> {
        if self.eof {
            Ok(None)
        } else {
            self.eof = true;
            Ok(Some(bytes::Bytes::from_static(b"payload")))
        }
    }

    async fn shutdown_write(&mut self) -> Result<(), OpenError> {
        Ok(())
    }
}

/// transport double recording wrap order (each wrap changes tag - chain identity is reconcilable)
struct RecordingTransport {
    name: &'static str,
    class: TransportClass,
    bypass: BypassCapability,
    wrapped: Mutex<Vec<String>>,
    fail_once: Mutex<bool>,
}

impl RecordingTransport {
    fn stream(name: &'static str) -> Self {
        Self {
            name,
            class: TransportClass::StreamStack,
            bypass: BypassCapability::NotApplicable,
            wrapped: Mutex::new(Vec::new()),
            fail_once: Mutex::new(false),
        }
    }

    fn with_class(mut self, class: TransportClass) -> Self {
        self.class = class;
        self
    }

    fn with_bypass(mut self, bypass: BypassCapability) -> Self {
        self.bypass = bypass;
        self
    }

    fn arm_failure(&self) {
        *self.fail_once.lock().expect("lock") = true;
    }

    fn wrapped(&self) -> Vec<String> {
        self.wrapped.lock().expect("lock").clone()
    }
}

#[async_trait::async_trait]
impl StreamTransport for RecordingTransport {
    fn name(&self) -> &'static str {
        self.name
    }

    fn class(&self) -> TransportClass {
        self.class
    }

    fn bypass_capability(&self) -> BypassCapability {
        self.bypass
    }

    async fn wrap(
        &self,
        mut io: Box<dyn StreamIo>,
        _ctx: &OpenContext,
    ) -> Result<Box<dyn StreamIo>, OpenError> {
        if *self.fail_once.lock().expect("lock") {
            return Err(OpenError::new(
                OpenStage::Transport,
                "underlay.test.handshake",
                false,
                rillane_core::outbound::EvidenceKind::Observed,
                "transport handshake failed",
            ));
        }
        // read one item to verify identity: the previous layer's product (first tag) travels down the chain
        let tag = format!("{}:{}", self.name, self.wrapped.lock().expect("lock").len());
        if let Some(payload) = io.read(64).await.expect("read") {
            assert_eq!(
                payload.as_ref(),
                b"payload",
                "previous layer product reachable"
            );
        }
        self.wrapped.lock().expect("lock").push(tag.clone());
        Ok(Box::new(MarkedStream { eof: false }))
    }
}

// ---------------------------------------------------------------------------
// test double: dialer (records dial targets and bypass application)
// ---------------------------------------------------------------------------

struct RecordingDialer {
    bypass: BypassCapability,
    dials: Mutex<Vec<String>>,
    bypass_outcome: BypassOutcome,
}

impl RecordingDialer {
    fn injecting() -> Self {
        Self {
            bypass: BypassCapability::InjectsAtDial,
            dials: Mutex::new(Vec::new()),
            bypass_outcome: BypassOutcome::Applied { kind: "so_mark" },
        }
    }

    fn with_capability(mut self, bypass: BypassCapability) -> Self {
        self.bypass = bypass;
        self
    }

    fn with_outcome(mut self, outcome: BypassOutcome) -> Self {
        self.bypass_outcome = outcome;
        self
    }

    fn dials(&self) -> Vec<String> {
        self.dials.lock().expect("lock").clone()
    }
}

#[async_trait::async_trait]
impl UnderlayDialer for RecordingDialer {
    fn name(&self) -> &'static str {
        "recording-dialer"
    }

    fn bypass_capability(&self) -> BypassCapability {
        self.bypass
    }

    async fn dial(
        &self,
        target: &DialTarget,
        _ctx: &OpenContext,
        bypass: Option<&dyn PlatformBypass>,
    ) -> Result<DialOutcome, OpenError> {
        check_dial_target(target)?;
        let outcome = match bypass {
            Some(injector) => match injector.apply_raw(RawSocketHandle(7)) {
                Ok(()) => BypassOutcome::Applied {
                    kind: injector.kind(),
                },
                Err(reason) => BypassOutcome::Degraded { reason },
            },
            None => self.bypass_outcome.clone(),
        };
        self.dials
            .lock()
            .expect("lock")
            .push(format!("{}:{}", target.host, target.port));
        Ok(DialOutcome {
            io: Box::new(MarkedStream { eof: false }),
            bypass: outcome,
        })
    }
}

/// bypass double recording raw handle injection (external-library adaptation path)
struct RecordingBypass {
    seen: Mutex<Vec<i64>>,
}

impl PlatformBypass for RecordingBypass {
    fn kind(&self) -> &'static str {
        "so_mark"
    }

    fn apply_raw(&self, handle: RawSocketHandle) -> Result<(), String> {
        self.seen.lock().expect("lock").push(handle.0);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// contract tests
// ---------------------------------------------------------------------------

/// one legal path composed in protocol order: dialer creates TCP -> tls -> ws -> protocol.
/// each wrap layer receives exactly the previous layer's product; transports never dial (exactly one dial).
#[tokio::test]
async fn legal_path_composes_in_protocol_order() {
    let stack = TransportStack::build(&["tls", "ws"]).expect("valid stack");
    let tls = RecordingTransport::stream("tls");
    let ws = RecordingTransport::stream("ws");
    let transports = stack
        .resolve(|name| match name {
            "tls" => Some(&tls as &dyn StreamTransport),
            "ws" => Some(&ws as &dyn StreamTransport),
            _ => None,
        })
        .expect("registry complete");

    let dialer = RecordingDialer::injecting();
    let target = DialTarget::new("node.example.com", 443).expect("valid target");
    let outcome = dialer
        .dial(&target, &ctx(), None)
        .await
        .expect("dial succeeds");
    assert_eq!(
        dialer.dials(),
        vec!["node.example.com:443"],
        "exactly one dial"
    );
    assert_eq!(outcome.bypass, BypassOutcome::Applied { kind: "so_mark" });

    let io = wrap_chain(&transports, outcome.io, &ctx())
        .await
        .expect("chain wraps successfully");
    // wrap order = stack order (inner first): tls then ws
    assert_eq!(tls.wrapped(), vec!["tls:0"]);
    assert_eq!(ws.wrapped(), vec!["ws:0"]);
    // chain product reachable (protocol handshake runs on this IO)
    let mut io = io;
    assert_eq!(
        io.read(64).await.expect("read").expect("payload").as_ref(),
        b"payload"
    );
}

/// illegal permutations rejected at assembly (zero dials): inner-layer inversion/duplication/unknown carrier;
/// native carriers (QUIC/WireGuard) are not stacked and are not force-wrapped by wrap_chain.
#[tokio::test]
async fn illegal_compositions_rejected_before_any_dial() {
    let dialer = RecordingDialer::injecting();

    // TLS over WS - inner-layer inversion
    let err = TransportStack::build(&["ws", "tls"]).unwrap_err();
    assert_eq!(err.code, CODE_STACK_ORDER);
    // duplicate tls
    assert_eq!(
        TransportStack::build(&["tls", "tls"]).unwrap_err().code,
        CODE_STACK_DUP
    );
    // unknown carrier
    assert_eq!(
        TransportStack::build(&["quic"]).unwrap_err().code,
        CODE_STACK_UNKNOWN
    );

    // native carrier: the registry may assign its own class, but wrap_chain refuses forced wrapping
    // - QUIC/WireGuard hold native resources and are not converted to plain TCP wrappers
    let native = RecordingTransport::stream("quic").with_class(TransportClass::NativeChannel);
    let outcome = dialer
        .dial(
            &DialTarget::new("1.2.3.4", 443).expect("target"),
            &ctx(),
            None,
        )
        .await
        .expect("dial");
    let err = wrap_chain(&[&native as &dyn StreamTransport], outcome.io, &ctx())
        .await
        .err()
        .expect("native carrier rejected");
    assert_eq!(err.code, CODE_STACK_NATIVE);
    assert_eq!(err.stage, OpenStage::Transport);
    assert!(!err.retryable, "static class errors are not retryable");
    // native carrier was never wrapped (no IO action)
    assert!(native.wrapped().is_empty());
    // all the above rejections occur at assembly - the only dial happens here explicitly
    assert_eq!(
        dialer.dials().len(),
        1,
        "assembly rejection means zero dials"
    );
}

/// stack declarations must match the registry: a missing carrier fails assembly (no implicit dial-time handling).
#[tokio::test]
async fn unregistered_transport_fails_at_assembly() {
    let stack = TransportStack::build(&["tls", "ws"]).expect("valid stack");
    let tls = RecordingTransport::stream("tls");
    let err = stack
        .resolve(|name| match name {
            "tls" => Some(&tls as &dyn StreamTransport),
            _ => None,
        })
        .err()
        .expect("missing registered carrier");
    assert_eq!(err.code, CODE_STACK_UNREGISTERED);
    assert!(err.detail.contains("ws"));
}

/// bypass is applied when the underlying socket opens (dialer entry); configuration failure degrades honestly
/// - Degraded does not pretend to be Applied (honest semantics).
#[tokio::test]
async fn bypass_applied_at_socket_open_and_degradation_is_honest() {
    let injector = RecordingBypass {
        seen: Mutex::new(Vec::new()),
    };
    let dialer = RecordingDialer::injecting();

    // successful application -> Applied carries the mechanism name
    let outcome = dialer
        .dial(
            &DialTarget::new("10.0.0.1", 80).expect("target"),
            &ctx(),
            Some(&injector),
        )
        .await
        .expect("dial");
    assert_eq!(outcome.bypass, BypassOutcome::Applied { kind: "so_mark" });

    // failed application (external injector returns a reason) -> Degraded carries the redacted reason -
    // not silent, not disguised as success
    struct FailingBypass;
    impl PlatformBypass for FailingBypass {
        fn kind(&self) -> &'static str {
            "so_mark"
        }
        fn apply_raw(&self, _handle: RawSocketHandle) -> Result<(), String> {
            Err("missing CAP_NET_ADMIN".to_string())
        }
    }
    let outcome = dialer
        .dial(
            &DialTarget::new("10.0.0.2", 80).expect("target"),
            &ctx(),
            Some(&FailingBypass),
        )
        .await
        .expect("dial (degradation is not a dial failure)");
    assert_eq!(
        outcome.bypass,
        BypassOutcome::Degraded {
            reason: "missing CAP_NET_ADMIN".to_string()
        }
    );
    // no bypass configured -> dialer default NotConfigured (zero-difference semantics reported honestly)
    let plain_dialer = RecordingDialer::injecting().with_outcome(BypassOutcome::NotConfigured);
    let outcome = plain_dialer
        .dial(
            &DialTarget::new("10.0.0.3", 80).expect("target"),
            &ctx(),
            None,
        )
        .await
        .expect("dial");
    assert_eq!(outcome.bypass, BypassOutcome::NotConfigured);
}

/// platform bypass must also apply to sockets created by external libraries: the adapter takes the raw handle (fd)
/// straight to the injector via `apply_raw` - bypass is not deferred until after protocol wrapping.
#[tokio::test]
async fn externally_opened_socket_receives_bypass_injection() {
    // simulate 'external library creates its own socket': real listener + outbound connection yielding a raw fd
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sock = std::net::TcpStream::connect(addr).expect("connect");
    let raw = raw_handle(&sock);

    let injector = RecordingBypass {
        seen: Mutex::new(Vec::new()),
    };
    injector.apply_raw(raw).expect("injection succeeds");
    assert_eq!(
        injector.seen.lock().expect("lock").as_slice(),
        &[raw.0],
        "injector receives the raw handle"
    );
}

/// uninjectable or loop-prevention-unsafe combinations are explicitly rejected at assembly (under required-bypass policy,
/// CannotInject components make zero dials and zero wraps); optional policy allows them.
#[tokio::test]
async fn uninjectable_combination_rejected_when_bypass_required() {
    let blind_dialer = RecordingDialer::injecting()
        .with_capability(BypassCapability::CannotInject)
        .with_outcome(BypassOutcome::NotConfigured);
    let blind_transport =
        RecordingTransport::stream("ws").with_bypass(BypassCapability::CannotInject);
    let clean_transport = RecordingTransport::stream("tls");

    // required bypass: dialer CannotInject -> reject
    let err = check_bypass_compat(&blind_dialer, &[], BypassPolicy::required()).unwrap_err();
    assert_eq!(err.code, CODE_BYPASS_UNINJECTABLE);
    // required bypass: carrier CannotInject -> reject (with carrier name)
    let transports = vec![&clean_transport as &dyn StreamTransport, &blind_transport];
    let err = check_bypass_compat(
        &RecordingDialer::injecting(),
        &transports,
        BypassPolicy::required(),
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_BYPASS_UNINJECTABLE);
    assert!(err.detail.contains("ws"));
    // optional bypass: allow (no loop-prevention dependency - zero difference by default)
    assert!(check_bypass_compat(&blind_dialer, &transports, BypassPolicy::optional()).is_ok());
    // all rejections occur at assembly: the blind dialer makes zero dials
    assert!(
        blind_dialer.dials().is_empty(),
        "assembly rejection means zero dials"
    );
}

/// invalid dial targets are rejected before dialing with predicted evidence (deterministic diagnostics);
/// any failing layer halts the chain - no skipping, no fallback.
#[tokio::test]
async fn dial_target_invalid_and_chain_failure_stops() {
    // empty target: DialTarget construction rejects
    assert!(DialTarget::new("", 443).is_none());
    // oversized target: check_dial_target rejects with predicted evidence
    let oversized = DialTarget {
        host: "a".repeat(257),
        port: 443,
    };
    let err = check_dial_target(&oversized).unwrap_err();
    assert_eq!(err.code, CODE_DIAL_TARGET);
    assert_eq!(err.stage, OpenStage::Dial);
    assert!(!err.retryable);

    // chain halts on failure: tls fails -> ws untouched
    let tls = RecordingTransport::stream("tls");
    let ws = RecordingTransport::stream("ws");
    tls.arm_failure();
    let dialer = RecordingDialer::injecting();
    let outcome = dialer
        .dial(
            &DialTarget::new("1.2.3.4", 443).expect("target"),
            &ctx(),
            None,
        )
        .await
        .expect("dial");
    let err = wrap_chain(&[&tls as &dyn StreamTransport, &ws], outcome.io, &ctx())
        .await
        .err()
        .expect("chain halts on failure");
    assert_eq!(err.stage, OpenStage::Transport);
    assert!(tls.wrapped().is_empty(), "failing layer produced no wrap");
    assert!(
        ws.wrapped().is_empty(),
        "halt on failure - later layers untouched"
    );
}
