//! RIL-097 outbound channel-establishment contract acceptance:
//! - Establishment separated from carriage: [`StreamOutbound::open_stream`]
//!   returns an already-established channel, with the business IO in the
//!   channel handle;
//! - One attempt per open (the outbound must not retry or reselect internally;
//!   fallback belongs to the session executor);
//! - Failures carry stage + stable code + evidence kind + redacted context;
//! - TCP byte streams and UDP datagram associations are type-separated;
//! - Target binding is explicit (fixed / multi-target); packet limit explicit.
//!
//! Pins the contract with minimal in-memory adapters; depends on no real
//! protocol library.

use std::sync::Mutex;

use bytes::Bytes;
use rillane_core::{
    DatagramIo, DatagramOutbound, EndpointRef, GenerationRef, OpenContext, OpenError, OpenStage,
    OutboundCapabilities, StreamIo, StreamOutbound, TargetBinding, CODE_OPEN_CANCELLED,
    CODE_OPEN_TIMEOUT,
};

// ---------- Minimal in-memory adapters ----------

struct MemStream {
    out: Vec<Bytes>,
    incoming: Vec<Bytes>,
    half_closed: bool,
}

#[async_trait::async_trait]
impl StreamIo for MemStream {
    async fn write_all(&mut self, data: Bytes) -> Result<usize, OpenError> {
        let n = data.len();
        self.out.push(data);
        Ok(n)
    }

    async fn read(&mut self, _max: usize) -> Result<Option<Bytes>, OpenError> {
        Ok(self.incoming.pop())
    }

    async fn shutdown_write(&mut self) -> Result<(), OpenError> {
        self.half_closed = true;
        Ok(())
    }
}

struct MemDatagram {
    sent: Vec<(EndpointRef, Bytes)>,
}

#[async_trait::async_trait]
impl DatagramIo for MemDatagram {
    async fn send(&mut self, target: &EndpointRef, payload: Bytes) -> Result<(), OpenError> {
        self.sent.push((target.clone(), payload));
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<(EndpointRef, Bytes)>, OpenError> {
        Ok(None)
    }
}

/// Adapter: `attempts` is counted by the adapter itself — proving "no second
/// attempt inside the outbound" can only be observed from the caller (the
/// fallback lives in the session executor, not the outbound).
struct MockStream {
    /// Open count (contract pins it: one open = one attempt)
    attempts: Mutex<u32>,
    fail_open: Option<OpenError>,
}

#[async_trait::async_trait]
impl StreamOutbound for MockStream {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::stream_only().with_transport("raw")
    }

    async fn open_stream(
        &self,
        _target: &EndpointRef,
        ctx: &OpenContext,
    ) -> Result<rillane_core::OpenedStream, OpenError> {
        // Contract (1): at establishment time, always check cancellation/deadline
        // first — work not started does not count as an attempt
        ctx.check_openable(0)?;
        *self.attempts.lock().unwrap() += 1;
        if let Some(err) = self.fail_open.clone() {
            return Err(err);
        }
        Ok(rillane_core::OpenedStream::new(
            "mock",
            EndpointRef::new("10.0.0.1", 443),
            "tls",
            42,
            Box::new(MemStream {
                out: Vec::new(),
                incoming: Vec::new(),
                half_closed: false,
            }),
        ))
    }
}

struct MockDatagram;

#[async_trait::async_trait]
impl DatagramOutbound for MockDatagram {
    fn name(&self) -> &'static str {
        "mock-udp"
    }

    fn capabilities(&self) -> OutboundCapabilities {
        OutboundCapabilities::stream_and_datagram(1500)
    }

    async fn open_association(
        &self,
        target: &TargetBinding,
        ctx: &OpenContext,
    ) -> Result<rillane_core::OpenedAssociation, OpenError> {
        ctx.check_openable(0)?;
        Ok(rillane_core::OpenedAssociation::new(
            "mock-udp",
            EndpointRef::new("10.0.0.2", 8388),
            "raw",
            0,
            target.clone(),
            1500,
            Some(5_000),
            Box::new(MemDatagram { sent: Vec::new() }),
        ))
    }
}

// ---------- Contract acceptance ----------

/// (1) Establishment separated from carriage: open returns an established
///    channel, and handshake mechanism results travel with the channel;
///    later reads/writes go through the channel handle, with no further
///    outbound involvement.
#[tokio::test]
async fn open_returns_channel_that_owns_protocol_state() {
    let mock = MockStream {
        attempts: Mutex::new(0),
        fail_open: None,
    };
    let ctx = OpenContext::new("s-1", GenerationRef::new("gen-1").unwrap()).unwrap();
    let target = EndpointRef::new("10.0.0.1", 443);

    let opened = mock.open_stream(&target, &ctx).await.unwrap();
    assert_eq!(opened.name(), "mock");
    assert_eq!(
        opened.transport(),
        "tls",
        "transport result is held by the channel"
    );
    assert_eq!(
        opened.handshake_ms(),
        42,
        "handshake result is held by the channel"
    );
    assert_eq!(opened.endpoint(), &EndpointRef::new("10.0.0.1", 443));

    // Business carriage goes through the channel: once the IO is taken out
    // the original handle is gone, and the outbound cannot intervene again
    let (endpoint, _transport, mut io) = opened.into_parts();
    assert_eq!(endpoint, EndpointRef::new("10.0.0.1", 443));
    io.write_all(Bytes::from_static(b"hello")).await.unwrap();
    assert!(io.shutdown_write().await.is_ok());
    assert_eq!(*mock.attempts.lock().unwrap(), 1, "one attempt per open");
}

/// (2) One attempt per open: a failure returns immediately, with no internal
///    retry or target reselection in the outbound. The session executor
///    decides fallback per RoutePlan (outside the contract, not inside the
///    outbound).
#[tokio::test]
async fn one_attempt_per_open_no_internal_retry() {
    let mock = MockStream {
        attempts: Mutex::new(0),
        fail_open: Some(OpenError::timeout(OpenStage::Handshake, "tls timed out")),
    };
    let ctx = OpenContext::new("s-2", GenerationRef::new("gen-2").unwrap()).unwrap();

    let err = mock
        .open_stream(&EndpointRef::new("1.1.1.1", 443), &ctx)
        .await
        .unwrap_err();
    assert_eq!(err.stage, OpenStage::Handshake);
    assert_eq!(err.code, CODE_OPEN_TIMEOUT);
    assert!(
        err.to_string().contains(CODE_OPEN_TIMEOUT),
        "failures must be diagnosable (stable code in the message)"
    );
    assert_eq!(*mock.attempts.lock().unwrap(), 1, "no internal retry");

    // Calling again is a new session-executor attempt, not an outbound retry
    let err2 = mock
        .open_stream(&EndpointRef::new("1.1.1.1", 443), &ctx)
        .await
        .unwrap_err();
    assert_eq!(*mock.attempts.lock().unwrap(), 2);
    assert_eq!(err2.stage, OpenStage::Handshake);
}

/// (3) Cancellation/deadline is intercepted at establishment time, producing
///    no open attempt and not retryable
#[tokio::test]
async fn cancel_aborts_before_attempt() {
    let mock = MockStream {
        attempts: Mutex::new(0),
        fail_open: None,
    };

    // The cancel token is already set
    let ctx = OpenContext::new("s-3", GenerationRef::new("gen-3").unwrap())
        .unwrap()
        .with_attempt_id(2)
        .with_deadline_ms(5_000)
        .with_dial_policy("mark-7");
    ctx.cancel.cancel();
    let err = mock
        .open_stream(&EndpointRef::new("1.2.3.4", 443), &ctx)
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_OPEN_CANCELLED);
    assert!(!err.retryable, "cancellation is not retryable");
    assert_eq!(
        *mock.attempts.lock().unwrap(),
        0,
        "no open attempt on cancel"
    );
    assert!(!ctx.is_expired(0));

    // Past deadline: intercepted the same way as a non-retryable failure, no
    // valid establishment produced by the outbound. The adapter supplies the
    // clock at the "check instant" (here now=0), so deadline 0 means reached.
    let expired = OpenContext::new("s-4", GenerationRef::new("gen-4").unwrap())
        .unwrap()
        .with_deadline_ms(0);
    assert!(expired.is_expired(0), "reaching the point means expired");
    assert!(expired.check_openable(0).is_err());
    let err2 = mock
        .open_stream(&EndpointRef::new("1.2.3.4", 443), &expired)
        .await
        .unwrap_err();
    assert_eq!(err2.code, CODE_OPEN_CANCELLED);
    assert!(!err2.retryable, "expiry is not retryable");
}

/// (4) TCP and UDP are separated: types are not interchangeable; datagram
///    associations make target binding and packet limit explicit.
#[tokio::test]
async fn stream_and_datagram_are_distinct_lifecycles() {
    let ctx = OpenContext::new("s-5", GenerationRef::new("gen-5").unwrap()).unwrap();
    let fixed = TargetBinding::Fixed {
        target: EndpointRef::new("10.0.0.2", 8388),
    };

    let assoc = MockDatagram.open_association(&fixed, &ctx).await.unwrap();
    assert_eq!(assoc.max_datagram_len(), 1500, "packet limit is explicit");
    assert_eq!(
        assoc.idle_timeout_ms(),
        Some(5_000),
        "idle deadline is explicit"
    );
    assert!(assoc.targets().allows(&EndpointRef::new("10.0.0.2", 8388)));
    assert!(
        !assoc.targets().allows(&EndpointRef::new("9.9.9.9", 53)),
        "a fixed target must not drift elsewhere"
    );

    let multi = TargetBinding::Multi {
        allowed: vec![EndpointRef::new("10.0.0.3", 53)],
    };
    assert!(multi.allows(&EndpointRef::new("10.0.0.3", 53)));
    assert!(!multi.allows(&EndpointRef::new("10.0.0.9", 53)));
}
