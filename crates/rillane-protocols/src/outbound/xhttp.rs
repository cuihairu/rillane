//! XHTTP transport (RIL-129, vless carrier)
//!
//! In-house client implementation of xray splithttp semantics (evaluation evidence
//! in protocol-backends.md#xhttp; wire format compared against Xray-core
//! transport/internet/splithttp/{config,dialer,client}.go): a family of HTTP/2
//! requests over TLS+ALPN h2 carries a raw byte stream -
//! - `packet-up`: download `GET {path}{session}` (the response body stream is the
//!   downlink); uplink is an ordered `POST {path}{session}/{seq}` series (chunked
//!   bodies, each POST expecting 200)
//! - `stream-one`: a single `POST {path}` (no session segment, Content-Type:
//!   application/grpc) with an open request body (EOS = uplink closed) and the
//!   response body as the downlink
//!
//! Mode boundary (anything unsupported is explicitly rejected to prevent silent
//! downgrade): `auto` resolves to `packet-up` under H2/no REALITY/no download
//! settings (same decision as xray dialer.go); `stream-up`/HTTP3/HTTP1.1/xmux/
//! browser dialer/padding obfs are all out of scope here.

use anyhow::{anyhow, Result};
use bytes::Bytes;
use h2::RecvStream;
use rand::RngCore;
use std::pin::Pin;
use std::sync::{atomic::AtomicBool, atomic::Ordering, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Uplink single-POST chunk cap (xray scMaxEachPostBytes defaults to 1MB; this
/// implementation uses 64KiB - chunking only affects POST frequency, not wire
/// semantics; the named boundary is recorded in the evaluation notes)
pub(crate) const MAX_POST_BODY: usize = 64 * 1024;

/// XHTTP mode (`auto` defaults to packet-up - under H2/no REALITY/no download
/// settings, same origin as xray dialer.go's decideHTTPVersion/mode parsing)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XhttpMode {
    PacketUp,
    StreamOne,
}

impl XhttpMode {
    /// IR `xhttp_mode` parsing (explicit rejection at dial time, no silent downgrade)
    pub(crate) fn parse(raw: &Option<String>) -> Result<Self> {
        match raw.as_deref() {
            None | Some("auto") | Some("") => Ok(Self::PacketUp),
            Some("packet-up") => Ok(Self::PacketUp),
            Some("stream-one") => Ok(Self::StreamOne),
            Some(other) => Err(anyhow!(
                "XHTTP mode supports auto/packet-up/stream-one only (stream-up/HTTP3/HTTP1.1 carriers not delivered), got: {other}"
            )),
        }
    }
}

/// session id: 16 random hex chars (xray's default path placement - the server treats
/// it as an opaque path segment; length/alphabet are not wire-format constraints)
fn generate_session_id() -> String {
    let mut raw = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

/// Build the request target from the base path: `{base}{session}/{seq}` (seq omitted
/// when None; query string preserved - xray GetNormalizedPath keeps query and path apart)
fn request_target(base: &str, session: &str, seq: Option<u64>) -> String {
    let (path, query) = match base.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base, None),
    };
    let mut target = String::with_capacity(path.len() + session.len() + 24);
    if !path.starts_with('/') {
        target.push('/');
    }
    target.push_str(path);
    if !target.ends_with('/') {
        target.push('/');
    }
    target.push_str(session);
    if let Some(seq) = seq {
        target.push('/');
        target.push_str(&seq.to_string());
    }
    if let Some(q) = query {
        target.push('?');
        target.push_str(q);
    }
    target
}

/// POST failure poison slot: a non-200/failed uplink POST leaves a named trace,
/// and both read and write halves end with that named error (no silent downgrade
/// into an empty stream)
#[derive(Default)]
struct Poison {
    failed: AtomicBool,
    message: Mutex<Option<String>>,
    /// Read-half parking wake slot: the read side registers its waker while parked
    /// on downlink data(), and uplink failure poisoning wakes it to recheck (poison
    /// sets the flag before taking the ticket, reader stores its ticket before
    /// rechecking - no missed-wakeup window)
    waker: Mutex<Option<std::task::Waker>>,
}

impl Poison {
    fn poison(&self, message: String) {
        self.message.lock().unwrap().get_or_insert(message);
        self.failed.store(true, Ordering::SeqCst);
        let waker = self.waker.lock().unwrap().take();
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn check(&self) -> std::io::Result<()> {
        if self.failed.load(Ordering::SeqCst) {
            let message = self
                .message
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "XHTTP uplink failed".into());
            return Err(std::io::Error::other(message));
        }
        Ok(())
    }
}

/// XHTTP tunnel duplex stream: read half (response body stream) + write half
/// (stream-one single request body / packet-up POST series). The protocol segment
/// (VLESS request header exchange + bidirectional pump) is reused directly.
pub(crate) struct XhttpStream {
    recv: XhttpReader,
    send: XhttpWriter,
}

// Manual Debug (the h2 stream face is not implemented): needed by test assertions
// (expect/expect_err) and the logging surface
impl std::fmt::Debug for XhttpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpStream").finish_non_exhaustive()
    }
}

/// Read half: h2 response body chunks -> raw byte stream (packet-up GET stream /
/// stream-one response body in the same shape); checks the poison slot first - on
/// uplink POST failure the read side ends with a named error rather than hanging
struct XhttpReader {
    recv: RecvStream,
    pending: Option<Bytes>,
    poison: Option<std::sync::Arc<Poison>>,
}

impl AsyncRead for XhttpReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(poison) = &self.poison {
            // Store the wake ticket first, then recheck the poison bit (paired with the poison
            // side setting the flag before taking the ticket - an uplink failure during
            // read parking wakes immediately, no missed-wakeup window)
            *poison.waker.lock().unwrap() = Some(cx.waker().clone());
            poison.check()?;
        }
        loop {
            if let Some(mut chunk) = self.pending.take() {
                let n = chunk.len().min(buf.remaining());
                let take = chunk.split_to(n);
                buf.put_slice(&take);
                if !chunk.is_empty() {
                    self.pending = Some(chunk);
                }
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    if data.is_empty() {
                        continue;
                    }
                    let len = data.len();
                    self.recv
                        .flow_control()
                        .release_capacity(len)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
                    self.pending = Some(data);
                }
                Some(Err(e)) => {
                    // Uplink failure wins with the named error (a 403 poison races the downlink stream
                    // reset - when the poison bit is set, end with the named error rather
                    // than the underlying h2 stream error)
                    if let Some(poison) = &self.poison {
                        poison.check()?;
                    }
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e,
                    )));
                }
                // Response body exhausted = server closed the stream (finished the target side)
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Write half (stream-one): the h2 request body is written directly in granted-capacity
/// chunks; shutdown sends EOS.
struct StreamOneWriter {
    send: h2::SendStream<Bytes>,
}

impl AsyncWrite for StreamOneWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(buf.len());
        match std::task::ready!(self.send.poll_capacity(cx)) {
            Some(Ok(granted)) => {
                if granted == 0 {
                    return Poll::Pending;
                }
                let n = granted.min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
                Poll::Ready(Ok(n))
            }
            Some(Err(e)) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e)))
            }
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "h2 stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.send
            .send_data(Bytes::new(), true)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e))?;
        Poll::Ready(Ok(()))
    }
}

/// Write half (packet-up): write chunks are pushed into a channel (within the chunk
/// cap) and the upload task POSTs them one by one. shutdown = take the sender (the
/// task exits after draining); a POST failure poisons both halves.
/// The channel is unbounded: backpressure comes from the relay write budget
/// (copy_bidirectional's buffer is bounded), POSTs wait serially for 200, and the
/// queue depth is constrained by the write half's pace.
struct PacketUpWriter {
    tx: Option<mpsc::UnboundedSender<Option<Bytes>>>,
    poison: std::sync::Arc<Poison>,
}

impl AsyncWrite for PacketUpWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.poison.check()?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(tx) = self.tx.as_ref() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "XHTTP uplink closed",
            )));
        };
        let n = buf.len().min(MAX_POST_BODY);
        tx.send(Some(Bytes::copy_from_slice(&buf[..n])))
            .map_err(|_| {
                std::io::Error::other(
                    "XHTTP uplink task exited (POST failure or connection closed)",
                )
            })?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Take the sender: the upload task exits after draining (no trailing empty
        // POST - same as xray)
        self.tx.take();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.send).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Open an XHTTP tunnel: h2 handshake -> establish the downlink stream / uplink face
/// by mode (`authority` is the effective Host/SNI; `path` is the node path with
/// session/seq appended as path segments).
/// Any unexpected status code is explicitly rejected (XHTTP has no separate error
/// response face - the HTTP status is the rejection face).
pub(crate) async fn xhttp_tunnel<S>(
    io: S,
    authority: &str,
    path: &str,
    mode: XhttpMode,
) -> Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client, conn) = h2::client::handshake(io).await?;
    // Connection driver: exits naturally once all streams finish / the peer closes
    tokio::spawn(async move {
        let _ = conn.await;
    });

    match mode {
        XhttpMode::StreamOne => {
            // stream-one: single POST {path} (no session segment), Content-Type:
            // application/grpc (per xray FillStreamRequest), open uplink body
            let uri = http::Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(path)
                .build()?;
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(uri)
                .header("content-type", "application/grpc")
                .body(())
                .map_err(|e| anyhow!("XHTTP request construction failed: {e}"))?;
            // Wait for readiness then send directly (poll_ready borrows &mut; consuming
            // ready(self) suits only single-request connections, while this face
            // carries the downlink stream and uplink POST series on one connection)
            std::future::poll_fn(|cx| client.poll_ready(cx)).await?;
            let (response, send) = client.send_request(req, false)?;
            let resp = response.await?;
            if resp.status() != http::StatusCode::OK {
                return Err(anyhow!(
                    "XHTTP stream-one handshake failed: HTTP {}",
                    resp.status()
                ));
            }
            Ok(XhttpStream {
                recv: XhttpReader {
                    recv: resp.into_body(),
                    pending: None,
                    poison: None,
                },
                send: XhttpWriter::StreamOne(StreamOneWriter { send }),
            })
        }
        XhttpMode::PacketUp => {
            let session = generate_session_id();
            // Download stream: GET {path}{session}, response body = downlink (establish the
            // downlink before the uplink, same order as xray Dial)
            let uri = http::Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(request_target(path, &session, None))
                .build()?;
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri(uri)
                .body(())
                .map_err(|e| anyhow!("XHTTP request construction failed: {e}"))?;
            std::future::poll_fn(|cx| client.poll_ready(cx)).await?;
            let (response, _) = client.send_request(req, true)?;
            let resp = response.await?;
            if resp.status() != http::StatusCode::OK {
                return Err(anyhow!(
                    "XHTTP download stream rejected: HTTP {}",
                    resp.status()
                ));
            }
            let recv = resp.into_body();

            // Uplink face: write chunks -> channel -> task POSTs {path}{session}/{seq} one by one
            let poison = std::sync::Arc::new(Poison::default());
            let (tx, mut rx) = mpsc::unbounded_channel::<Option<Bytes>>();
            let up_authority = authority.to_string();
            let up_path = path.to_string();
            let up_session = session.clone();
            let up_poison = poison.clone();
            tokio::spawn(async move {
                let mut client = client;
                let mut seq: u64 = 0;
                while let Some(Some(chunk)) = rx.recv().await {
                    let uri = http::Uri::builder()
                        .scheme("https")
                        .authority(up_authority.as_str())
                        .path_and_query(request_target(&up_path, &up_session, Some(seq)))
                        .build();
                    let Ok(uri) = uri else {
                        up_poison.poison("XHTTP uplink request construction failed".into());
                        break;
                    };
                    let req = http::Request::builder()
                        .method(http::Method::POST)
                        .uri(uri)
                        .header("content-length", chunk.len().to_string())
                        .body(())
                        .ok();
                    let Some(req) = req else {
                        up_poison.poison("XHTTP uplink request construction failed".into());
                        break;
                    };
                    if std::future::poll_fn(|cx| client.poll_ready(cx))
                        .await
                        .is_err()
                    {
                        up_poison.poison(format!("XHTTP uplink POST #{seq} send failed"));
                        break;
                    }
                    let Ok((respond, mut send)) = client.send_request(req, false) else {
                        up_poison.poison(format!("XHTTP uplink POST #{seq} send failed"));
                        break;
                    };
                    // Capacity-driven framing: h2 send_data requires the granted capacity to cover
                    // the whole chunk (a 64KiB chunk exceeds the default stream window,
                    // so DATA frames must be split by granted capacity)
                    send.reserve_capacity(chunk.len());
                    let mut body = chunk;
                    let mut posted = true;
                    while !body.is_empty() {
                        match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                            Some(Ok(granted)) if granted > 0 => {
                                let take = body.split_to(granted.min(body.len()));
                                send.reserve_capacity(body.len());
                                if send.send_data(take, false).is_err() {
                                    up_poison
                                        .poison(format!("XHTTP uplink POST #{seq} send failed"));
                                    posted = false;
                                    break;
                                }
                            }
                            Some(Ok(_)) => send.reserve_capacity(body.len()),
                            Some(Err(e)) => {
                                up_poison.poison(format!("XHTTP uplink POST #{seq} failed: {e}"));
                                posted = false;
                                break;
                            }
                            None => {
                                up_poison.poison(format!("XHTTP uplink POST #{seq} stream closed"));
                                posted = false;
                                break;
                            }
                        }
                    }
                    if !posted {
                        break;
                    }
                    let _ = send.send_data(Bytes::new(), true); // EOS
                    match respond.await {
                        Ok(resp) if resp.status() == http::StatusCode::OK => {}
                        Ok(resp) => {
                            up_poison.poison(format!(
                                "XHTTP uplink POST #{seq} rejected: HTTP {}",
                                resp.status()
                            ));
                            break;
                        }
                        Err(e) => {
                            up_poison.poison(format!("XHTTP uplink POST #{seq} failed: {e}"));
                            break;
                        }
                    }
                    seq += 1;
                }
            });

            Ok(XhttpStream {
                recv: XhttpReader {
                    recv,
                    pending: None,
                    poison: Some(std::sync::Arc::clone(&poison)),
                },
                send: XhttpWriter::PacketUp(PacketUpWriter {
                    tx: Some(tx),
                    poison,
                }),
            })
        }
    }
}

/// Write-half dispatch (an enum to avoid trait object boxing)
enum XhttpWriter {
    StreamOne(StreamOneWriter),
    PacketUp(PacketUpWriter),
}

impl AsyncWrite for XhttpWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            XhttpWriter::StreamOne(w) => Pin::new(w).poll_write(cx, buf),
            XhttpWriter::PacketUp(w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            XhttpWriter::StreamOne(w) => Pin::new(w).poll_flush(cx),
            XhttpWriter::PacketUp(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            XhttpWriter::StreamOne(w) => Pin::new(w).poll_shutdown(cx),
            XhttpWriter::PacketUp(w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// Mode parsing: legal set + out-of-range explicit rejection
    #[test]
    fn mode_parse_boundary() {
        assert_eq!(XhttpMode::parse(&None).unwrap(), XhttpMode::PacketUp);
        assert_eq!(
            XhttpMode::parse(&Some("auto".into())).unwrap(),
            XhttpMode::PacketUp
        );
        assert_eq!(
            XhttpMode::parse(&Some("packet-up".into())).unwrap(),
            XhttpMode::PacketUp
        );
        assert_eq!(
            XhttpMode::parse(&Some("stream-one".into())).unwrap(),
            XhttpMode::StreamOne
        );
        let err = XhttpMode::parse(&Some("stream-up".into())).unwrap_err();
        assert!(err.to_string().contains("stream-up"), "{err}");
        let err = XhttpMode::parse(&Some("h3".into())).unwrap_err();
        assert!(err.to_string().contains("supports"), "{err}");
    }

    /// Request target: session/seq path segments + query preserved + slash normalization
    #[test]
    fn request_target_shape() {
        assert_eq!(request_target("/upload", "abc123", None), "/upload/abc123");
        assert_eq!(
            request_target("/upload", "abc123", Some(7)),
            "/upload/abc123/7"
        );
        // xray semantics: path placement requires a trailing slash (GetNormalizedPath)
        assert_eq!(request_target("/up", "s", None), "/up/s");
        assert_eq!(request_target("/", "s", Some(0)), "/s/0");
        // Query string stays at the end (path segment appending does not swallow the query)
        assert_eq!(request_target("/u?ed=2560", "s", Some(2)), "/u/s/2?ed=2560");
    }

    /// session id: 16 random hex chars, different each time
    #[test]
    fn session_id_shape() {
        let a = generate_session_id();
        let b = generate_session_id();
        assert_eq!(a.len(), 16, "{a}");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        assert_ne!(a, b, "random sessions must not collide");
    }

    /// mock h2 server (stream-one): POST + Content-Type check -> 200 -> echo the full
    /// request body to the response body after EOS, then EOS
    ///
    /// The h2 server's RecvStream::data() does not drive the connection: the handler
    /// must run in its own task while the accept loop stays resident reading the socket
    /// (if nobody drives the connection while awaiting body.data(), both sides hang -
    /// same as h2.rs/grpc.rs)
    async fn spawn_stream_one_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let mut conn = h2::server::handshake(socket).await.unwrap();
            while let Some(req) = conn.accept().await {
                let (req, mut respond) = req.unwrap();
                tokio::spawn(async move {
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(req.uri().path(), "/xh");
                    assert_eq!(
                        req.headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok()),
                        Some("application/grpc"),
                        "stream-one must carry the grpc Content-Type (xray FillStreamRequest semantics)"
                    );
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut stream = respond.send_response(response, false).unwrap();
                    let mut body = req.into_body();
                    let mut pending = Bytes::new();
                    loop {
                        if pending.is_empty() {
                            match body.data().await {
                                Some(Ok(chunk)) => {
                                    let len = chunk.len();
                                    body.flow_control().release_capacity(len).unwrap();
                                    if chunk.is_empty() {
                                        continue; // EOS frame
                                    }
                                    pending = chunk;
                                }
                                Some(Err(_)) | None => break,
                            }
                        }
                        let out = pending.split_to(pending.len().min(64));
                        stream.send_data(out, false).unwrap();
                    }
                    stream.send_data(Bytes::new(), true).unwrap();
                });
            }
        });
        addr
    }

    /// Capacity-driven h2 send (fixture helper): split frames by granted capacity until done
    async fn h2_send_all(send: &mut h2::SendStream<Bytes>, mut data: Bytes) {
        while !data.is_empty() {
            send.reserve_capacity(data.len());
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(granted)) if granted > 0 => {
                    let take = data.split_to(granted.min(data.len()));
                    send.reserve_capacity(data.len());
                    send.send_data(take, false).unwrap();
                }
                Some(Ok(_)) => send.reserve_capacity(data.len()),
                _ => panic!("h2 download stream send failed"),
            }
        }
    }

    /// mock h2 server (packet-up): a GET {session} download stream + POST
    /// {session}/{seq} collected in order; once `expected_posts` POSTs arrive,
    /// replay them in seq order into the GET response body and close (asserting URL
    /// shape and seq sequence item by item is the mirrored peer's core duty; xray
    /// packet-up has no explicit uplink EOF signal, so the test closes deterministically
    /// after the expected POST count)
    ///
    /// Connection driving as in stream-one: the accept loop drives via select while
    /// handlers run in separate tasks; replay also runs in its own task (>64KiB relies
    /// on client window updates, so someone must keep driving the connection)
    async fn spawn_packet_up_server(
        expected_posts: usize,
        record_seq: impl Fn(u64) + Send + 'static,
    ) -> String {
        use std::sync::{Arc, Mutex};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            // Enlarge stream/connection windows to 1MiB: a 64KiB POST chunk exceeds the
            // default 65535 window, and drain/update interdependence depends on h2
            // server WINDOW_UPDATE timing; the mirrored peer does not replicate that
            // detail (the tested contract is URL/seq/reassembly shape, not window tuning)
            let mut conn = h2::server::Builder::new()
                .initial_window_size(1 << 20)
                .initial_connection_window_size(1 << 20)
                .handshake::<_, Bytes>(socket)
                .await
                .unwrap();
            let uploads: Arc<Mutex<std::collections::BTreeMap<u64, Vec<u8>>>> =
                Arc::new(Mutex::new(std::collections::BTreeMap::new()));
            let session: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
            let download: Arc<Mutex<Option<h2::SendStream<Bytes>>>> = Arc::new(Mutex::new(None));
            let done = Arc::new(tokio::sync::Notify::new());
            loop {
                tokio::select! {
                    req = conn.accept() => {
                        let Some(req) = req else {
                            break;
                        };
                        let (req, mut respond) = req.unwrap();
                        let parts = req.uri().path().split('/').collect::<Vec<_>>();
                        if req.method() == http::Method::GET {
                            // GET {base}/{session}
                            assert_eq!(
                                parts.len(),
                                3,
                                "GET shape /{{base}}/{{session}}: {}",
                                req.uri().path()
                            );
                            *session.lock().unwrap() = parts[2].to_string();
                            assert!(!parts[2].is_empty(), "session segment must not be empty");
                            let response = http::Response::builder().status(200).body(()).unwrap();
                            *download.lock().unwrap() =
                                Some(respond.send_response(response, false).unwrap());
                            continue;
                        }
                        // POST {base}/{session}/{seq}
                        assert_eq!(
                            parts.len(),
                            4,
                            "POST shape /{{base}}/{{session}}/{{seq}}: {}",
                            req.uri().path()
                        );
                        assert_eq!(
                            parts[2],
                            session.lock().unwrap().as_str(),
                            "POST session segment must match the GET"
                        );
                        let seq: u64 = parts[3].parse().expect("seq must be numeric");
                        record_seq(seq);
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(response, true).unwrap();
                        let uploads_h = uploads.clone();
                        let done_h = done.clone();
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut acc = Vec::new();
                            // Empty chunk = EOS (semantic line); errors/stream end exit the same way
                            while let Some(Ok(chunk)) = body.data().await {
                                let len = chunk.len();
                                body.flow_control().release_capacity(len).unwrap();
                                if chunk.is_empty() {
                                    break; // EOS
                                }
                                acc.extend_from_slice(&chunk);
                            }
                            let mut map = uploads_h.lock().unwrap();
                            map.insert(seq, acc);
                            let full = map.len() >= expected_posts;
                            drop(map);
                            if full {
                                done_h.notify_one();
                            }
                        });
                    }
                    _ = done.notified() => {
                        break;
                    }
                }
            }
            // Reaching the expected POST count = upload finished: replay the downlink in seq
            // order (capacity driven - a >64KiB replay body exceeds the default window, so
            // frames must be split by granted capacity; run in its own task, driving is left
            // to the closing accept loop)
            let dl = download.lock().unwrap().take();
            if let Some(mut dl) = dl {
                let ordered = {
                    let mut map = uploads.lock().unwrap();
                    let mut ordered = Vec::new();
                    for part in map.values() {
                        ordered.extend_from_slice(part);
                    }
                    map.clear();
                    Bytes::from(ordered)
                };
                tokio::spawn(async move {
                    h2_send_all(&mut dl, ordered).await;
                    dl.send_data(Bytes::new(), true).unwrap();
                });
            }
            // Downlink frames must keep flowing until the client reads them all (a direct drop
            // would RST before frames flush)
            while conn.accept().await.is_some() {}
        });
        addr
    }

    #[tokio::test]
    async fn stream_one_roundtrip_byte_exact() {
        let addr = spawn_stream_one_server().await;
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let mut stream = xhttp_tunnel(tcp, "example.com", "/xh", XhttpMode::StreamOne)
            .await
            .expect("tunnel established");

        let payload = deterministic_payload(4096);
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload, "stream-one roundtrip must be byte-exact");
    }

    #[tokio::test]
    async fn packet_up_roundtrip_reassembles_by_seq() {
        // seq shape: contiguous from 0 (asserted item by item as the mirrored peer does);
        // > 64KiB triggers multi-POST chunking (MAX_POST_BODY boundary check) -> exactly 3 POSTs
        let payload = deterministic_payload(MAX_POST_BODY * 2 + 1234);
        let seqs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seqs_task = seqs.clone();
        let addr = spawn_packet_up_server(3, move |seq| {
            seqs_task.lock().unwrap().push(seq);
        })
        .await;
        let tcp = TcpStream::connect(&addr).await.unwrap();
        let mut stream = xhttp_tunnel(tcp, "example.com", "/up", XhttpMode::PacketUp)
            .await
            .expect("tunnel established");

        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(
            echoed, payload,
            "packet-up reassembly by seq must be byte-exact"
        );

        let got = seqs.lock().unwrap().clone();
        assert_eq!(got, vec![0, 1, 2], "seq must be contiguous from 0: {got:?}");
    }

    /// Non-200 download stream explicitly rejected (XHTTP has no separate error
    /// response face - the HTTP status is the rejection face)
    #[tokio::test]
    async fn download_non_200_refused_by_name() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let mut conn = h2::server::handshake(socket).await.unwrap();
            let Some(req) = conn.accept().await else {
                return;
            };
            let (req, mut respond) = req.unwrap();
            assert_eq!(req.method(), http::Method::GET);
            let response = http::Response::builder().status(403).body(()).unwrap();
            let _ = respond.send_response(response, true);
            // The 403 response head must keep flowing until the client reads it (a direct drop
            // would cut the connection first)
            while conn.accept().await.is_some() {}
        });

        let tcp = TcpStream::connect(&addr).await.unwrap();
        let err = xhttp_tunnel(tcp, "example.com", "/xh", XhttpMode::PacketUp)
            .await
            .expect_err("non-200 must be rejected");
        assert!(err.to_string().contains("403"), "{err}");
    }

    fn deterministic_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + 3) as u8).collect()
    }
}
